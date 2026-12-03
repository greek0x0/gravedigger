// gravedigger digs up public exploits and PoCs for any product, version or CVE.
package main

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

var commands = map[string]bool{"search": true, "view": true, "get": true, "config": true, "update": true, "stats": true}

const usage = `usage:
  gravedigger <product> [version]        find CVEs + exploits     gravedigger mod_ssl 2.8.4
  gravedigger <CVE-ID> [...]             everything for a CVE     gravedigger CVE-2003-0201
  gravedigger "<service banner>"         one search per product   gravedigger "Apache/1.3.20 mod_ssl/2.8.4"

  gravedigger view <ref> [file]          read an exploit in the terminal (saves it to the exploits folder)
  gravedigger get <ref> [...]            save exploits to the exploits folder without opening them
  gravedigger config exploits-dir [DIR]  show or set the exploits folder
  gravedigger update [--force]           refresh the local index
  gravedigger stats                      show what the index holds

  <ref> is what a result line shows:     EDB-764 · exploit/linux/samba/trans2open
                                         nuclei:CVE-2021-41773 · owner/repo (GitHub PoC)

search options:
  -n, --limit N       CVEs to show per search (default 15, 0 = all)
  -x, --pocs N        GitHub PoCs to show per CVE (default 5, 0 = all)
  -a, --all-cves      also list matching CVEs that have no public exploit
  -w, --wide          loosen product matching (vendor-wide)
  -j, --json          machine-readable output

view / get options:
  -o, --out DIR       use this folder instead of the configured exploits folder
      --force         download again even if already saved
      --no-pager      print straight to the terminal

general:
  -q, --quiet         no banner
      --no-color      plain text
`

type options struct {
	query                                                              []string
	limit, pocs                                                        int
	allCVEs, wide, asJSON, quiet, noColor, force, noPager, help, showV bool
	out                                                                string
}

// parseArgs accepts options anywhere on the line: -n 5, -n5, --limit 5, --limit=5, and "--" to end options.
func parseArgs(argv []string) (options, error) {
	o := options{limit: 15, pocs: 5}
	bools := map[string]*bool{
		"-a": &o.allCVEs, "--all-cves": &o.allCVEs, "-w": &o.wide, "--wide": &o.wide, "-j": &o.asJSON, "--json": &o.asJSON,
		"-q": &o.quiet, "--quiet": &o.quiet, "--no-color": &o.noColor, "--force": &o.force, "--no-pager": &o.noPager,
		"-h": &o.help, "--help": &o.help, "-V": &o.showV, "--version": &o.showV,
	}
	ints := map[string]*int{"-n": &o.limit, "--limit": &o.limit, "-x": &o.pocs, "--pocs": &o.pocs}
	strs := map[string]*string{"-o": &o.out, "--out": &o.out}
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "--" {
			o.query = append(o.query, argv[i+1:]...)
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			o.query = append(o.query, arg)
			continue
		}
		name, value, hasValue := arg, "", false
		if strings.HasPrefix(arg, "--") {
			if eq := strings.IndexByte(arg, '='); eq > 0 {
				name, value, hasValue = arg[:eq], arg[eq+1:], true
			}
		} else if len(arg) > 2 {
			name, value, hasValue = arg[:2], arg[2:], true
		}
		if flag, ok := bools[name]; ok && !hasValue {
			*flag = true
			continue
		}
		_, isInt := ints[name]
		_, isStr := strs[name]
		if !isInt && !isStr {
			return o, fmt.Errorf("unrecognized argument: %s", arg)
		}
		if !hasValue {
			if i+1 >= len(argv) {
				return o, fmt.Errorf("argument %s: expected one argument", name)
			}
			i++
			value = argv[i]
		}
		if isInt {
			n, err := strconv.Atoi(value)
			if err != nil {
				return o, fmt.Errorf("argument %s: invalid int value: %q", name, value)
			}
			*ints[name] = n
		} else {
			*strs[name] = value
		}
	}
	return o, nil
}

// --------------------------------------------------------------------------- JSON shapes

type exploitJSON struct {
	Source       string `json:"source"`
	ID           string `json:"id"`
	Title        string `json:"title"`
	URL          string `json:"url"`
	Date         string `json:"date"`
	Author       string `json:"author"`
	Type         string `json:"type"`
	Platform     string `json:"platform"`
	Verified     bool   `json:"verified"`
	Stars        int    `json:"stars"`
	VersionMatch bool   `json:"version_match"`
	Trust        int    `json:"trust"`
	TrustSource  string `json:"trust_source"`
}

type groupJSON struct {
	CVE          string        `json:"cve"`
	CVSS         *float64      `json:"cvss"`
	Severity     string        `json:"severity"`
	Published    string        `json:"published"`
	Product      string        `json:"product"`
	KnownExploit bool          `json:"known_exploited"`
	KEVAdded     *string       `json:"kev_added"`
	Trust        int           `json:"trust"`
	Confidence   string        `json:"confidence"`
	Description  string        `json:"description"`
	Exploits     []exploitJSON `json:"exploits"`
}

type resultJSON struct {
	Query    string        `json:"query"`
	Products *[]string     `json:"products,omitempty"`
	Results  []groupJSON   `json:"results"`
	Without  *[]string     `json:"cves_without_exploit,omitempty"`
	Unlinked []exploitJSON `json:"unlinked_exploits"`
}

func toExploitJSON(e *exploit, matched bool) exploitJSON {
	return exploitJSON{e.Source, e.ExtID, e.Title, e.URL, e.Date, e.Author, e.Type, e.Platform, e.Verified != 0, e.Stars, matched,
		trust(e), trustName[trust(e)]}
}

func toGroupJSON(g *group) groupJSON {
	out := groupJSON{CVE: g.CVE, CVSS: g.CVSS, Severity: g.Severity, Published: g.Published, Product: g.Product,
		KnownExploit: g.KEV != "", Trust: g.tier(), Confidence: confidence[g.tier()], Description: g.Description, Exploits: []exploitJSON{}}
	if g.KEV != "" {
		out.KEVAdded = &g.KEV
	}
	for _, e := range sortedExploits(g) {
		out.Exploits = append(out.Exploits, toExploitJSON(e, g.Matched[e.ID]))
	}
	return out
}

// --------------------------------------------------------------------------- commands

func runSearch(db *sql.DB, o options, p painter) int {
	width, _ := termSize(110, 20)
	if width > 140 {
		width = 140
	}
	limit, pocs := o.limit, o.pocs
	if limit < 0 {
		limit = 0
	}
	if pocs < 0 {
		pocs = 0
	}
	var cveIDs, words []string
	for _, w := range o.query {
		if cveFullRe.MatchString(w) {
			cveIDs = append(cveIDs, strings.ToUpper(w))
		} else {
			words = append(words, w)
		}
	}
	segments := parseQuery(words)
	if len(cveIDs) == 0 && len(segments) == 0 {
		fmt.Print(usage + "\n")
		return 2
	}
	output := []resultJSON{}
	var first *exploit

	for _, cve := range cveIDs {
		g := lookupCVE(db, cve)
		known := g.Description != "" || len(g.Exploits) > 0
		res := resultJSON{Query: cve, Results: []groupJSON{}, Unlinked: []exploitJSON{}}
		if known {
			res.Results = append(res.Results, toGroupJSON(g))
		}
		output = append(output, res)
		if first == nil && len(g.Exploits) > 0 {
			first = sortedExploits(g)[0]
		}
		if o.asJSON {
			continue
		}
		if known {
			printGroup(g, p, width, pocs, false)
		} else {
			fmt.Println(p.paint("\n  "+cve+" is not in the index (not published yet, rejected, or mistyped)", "yellow"))
		}
	}

	for _, seg := range segments {
		res := search(db, seg.Terms, seg.Version, o.wide)
		label := strings.Join(seg.Terms, " ")
		if seg.Version != "" {
			label += " " + seg.Version
		}
		var withX, without []*group
		for _, g := range res.Groups {
			if len(g.Exploits) > 0 {
				withX = append(withX, g)
			} else {
				without = append(without, g)
			}
		}
		pool := withX
		if o.allCVEs {
			pool = append(append([]*group{}, withX...), without...)
		}
		shown := pool
		if limit > 0 && len(shown) > limit {
			shown = shown[:limit]
		}
		if first == nil && len(withX) > 0 {
			first = sortedExploits(withX[0])[0]
		}
		products := res.Products
		if products == nil {
			products = []string{}
		}
		withoutIDs := []string{}
		for _, g := range without {
			withoutIDs = append(withoutIDs, g.CVE)
		}
		item := resultJSON{Query: label, Products: &products, Results: []groupJSON{}, Without: &withoutIDs, Unlinked: []exploitJSON{}}
		for _, g := range shown {
			item.Results = append(item.Results, toGroupJSON(g))
		}
		for _, e := range res.Orphans {
			item.Unlinked = append(item.Unlinked, toExploitJSON(e, true))
		}
		output = append(output, item)
		if o.asJSON {
			continue
		}

		total := len(res.Orphans)
		for _, g := range withX {
			total += len(g.Exploits)
		}
		rule := p.paint(strings.Repeat("═", width), "grey")
		fmt.Println("\n" + rule)
		fmt.Printf(" %s  %s\n", p.paint("⚰  "+label, "bold"),
			p.paint(fmt.Sprintf("%d CVEs with exploits · %d exploits/PoCs · %d CVEs without", len(withX), total, len(without)), "grey"))
		if len(res.Products) > 0 {
			names, more := res.Products, ""
			if len(names) > 6 {
				more = fmt.Sprintf(" +%d more", len(names)-6)
				names = names[:6]
			}
			fmt.Println(p.paint("    matched NVD product: "+strings.Join(names, ", ")+more, "grey"))
		}
		fmt.Println(rule)
		for _, g := range shown {
			printGroup(g, p, width, pocs, seg.Version != "")
		}
		if len(pool) > len(shown) {
			fmt.Println(p.paint(fmt.Sprintf("\n  … %d more CVEs not shown (raise -n, or -n 0 for all)", len(pool)-len(shown)), "yellow"))
		}
		if len(res.Orphans) > 0 {
			limitOrphans := limit
			if limitOrphans == 0 || limitOrphans > len(res.Orphans) {
				limitOrphans = len(res.Orphans)
			}
			fmt.Println("\n" + p.paint("▌ ", "yellow") + p.paint("Exploits with no CVE assigned", "bold"))
			for _, e := range res.Orphans[:limitOrphans] {
				printExploit(e, p, width, seg.Version != "")
			}
			if len(res.Orphans) > limitOrphans {
				fmt.Println(p.paint(fmt.Sprintf("    … %d more (raise -n)", len(res.Orphans)-limitOrphans), "grey"))
			}
		}
		if len(without) > 0 && !o.allCVEs {
			fmt.Println(p.paint(fmt.Sprintf("\n  %d more CVEs affect this target but have no public exploit indexed (-a to list)", len(without)), "grey"))
		}
		if len(res.Groups) == 0 && len(res.Orphans) == 0 {
			fmt.Println(p.paint("\n  nothing buried here. Try fewer words, drop the version, or use -w.", "yellow"))
		} else if seg.Version != "" {
			fmt.Println(p.paint("\n  ● = exploit title explicitly covers version "+seg.Version+
				"   ·   sorted by trust: Exploit-DB ✔, Metasploit, Exploit-DB, Nuclei, GitHub", "grey"))
		}
	}

	if o.asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		enc.Encode(output)
	} else if first != nil {
		ref := refOf(first)
		fmt.Println(p.paint(fmt.Sprintf("\n  read one: gravedigger view %s   ·   save it: gravedigger get %s", ref, ref), "grey"))
	}
	for _, r := range output {
		if len(r.Results) > 0 || len(r.Unlinked) > 0 {
			return 0
		}
	}
	return 1
}

// page shows long text through a pager when a person is watching; otherwise it just prints.
func page(text string, o options) {
	_, rows := termSize(110, 40)
	if o.noPager || !isTTY(os.Stdout) || strings.Count(text, "\n") < rows-1 {
		fmt.Print(text)
		return
	}
	pager := os.Getenv("PAGER")
	if pager == "" {
		pager = "less"
	}
	args := []string{}
	if filepath.Base(pager) == "less" {
		args = []string{"-R"}
	}
	cmd := exec.Command(pager, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(text), os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) { // pager missing: fall back to plain output
			fmt.Print(text)
		}
	}
}

// readText returns the file as text, or ok=false for a binary file.
func readText(path string) (string, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	head := data
	if len(head) > 8192 {
		head = head[:8192]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return "", false
	}
	return strings.ToValidUTF8(string(data), "�"), true
}

func obtain(db *sql.DB, ref, base string, o options) (*exploit, string) {
	e := resolve(db, ref)
	if e == nil {
		logf("[!] %s: not an exploit in the index (use a ref from a result line, e.g. EDB-764 or owner/repo)", ref)
		return nil, ""
	}
	path, note, err := fetchExploit(e, base, o.force)
	if err != nil {
		logf("[!] %s: download failed (%v)", ref, err)
		return e, ""
	}
	if path == "" {
		logf("[!] %s: %s", ref, note)
	}
	return e, path
}

func runGet(db *sql.DB, o options, p painter) int {
	base, status := exploitsDir(db, o.out), 0
	for _, ref := range o.query {
		e, path := obtain(db, ref, base, o)
		if path == "" {
			status = 1
			continue
		}
		title := []rune(collapse(e.Title))
		if len(title) > 100 {
			title = title[:100]
		}
		fmt.Printf("%s  %s\n  -> %s\n", p.paint(refOf(e), "green", "bold"), string(title), path)
	}
	return status
}

func runView(db *sql.DB, o options, p painter) int {
	base := exploitsDir(db, o.out)
	ref, wanted := o.query[0], strings.Join(o.query[1:], " ")
	e, path := obtain(db, ref, base, o)
	if path == "" {
		return 1
	}
	out := []string{p.paint(refOf(e), "green", "bold") + "  " + collapse(e.Title), p.paint("source  "+e.URL, "grey")}
	target := path
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		files := repoFiles(path)
		if wanted != "" {
			target = inside(path, wanted)
			if info, err := os.Stat(target); target == "" || err != nil || info.IsDir() {
				logf("[!] no file %q in %s - run without a file name to list them", wanted, ref)
				return 1
			}
		} else {
			readme := ""
			for _, f := range files {
				if strings.HasPrefix(strings.ToLower(filepath.Base(f)), "readme") {
					readme = f
					break
				}
			}
			out = append(out, p.paint("saved   "+path, "grey"),
				p.paint("unvetted GitHub repository: read the code before you run any of it", "yellow"),
				"\n"+p.paint(fmt.Sprintf("files (%d)", len(files)), "bold"))
			for i, f := range files {
				if i == 200 {
					out = append(out, p.paint(fmt.Sprintf("  … %d more", len(files)-200), "grey"))
					break
				}
				out = append(out, "  "+f)
			}
			out = append(out, p.paint("\nread one: gravedigger view "+ref+" <file>", "grey"))
			target = ""
			if readme != "" {
				target = filepath.Join(path, filepath.FromSlash(readme))
				out = append(out, "\n"+p.paint("── "+readme+" "+strings.Repeat("─", 40), "grey"))
			}
		}
	}
	if target != "" {
		if target == path || wanted != "" { // a single file: say where it lives
			out = append(out, p.paint("saved   "+target, "grey"), p.paint(strings.Repeat("─", 60), "grey"))
		}
		if text, ok := readText(target); ok {
			out = append(out, strings.TrimRight(text, "\n"))
		} else {
			out = append(out, p.paint("(binary file - open it from the path above)", "yellow"))
		}
	}
	page(strings.Join(out, "\n")+"\n", o)
	return 0
}

func runConfig(db *sql.DB, o options) int {
	if len(o.query) == 0 {
		fmt.Println("exploits-dir  " + exploitsDir(db, ""))
		return 0
	}
	if o.query[0] != "exploits-dir" || len(o.query) > 2 {
		logf("usage: gravedigger config exploits-dir [DIR]")
		return 2
	}
	if len(o.query) == 2 {
		if err := setExploitsDir(db, o.query[1]); err != nil {
			logf("[!] cannot use that folder: %v", err)
			return 1
		}
		if os.Getenv("GRAVEDIGGER_EXPLOITS") != "" {
			logf("[!] GRAVEDIGGER_EXPLOITS is set and overrides this setting")
		}
	}
	fmt.Println("exploits-dir  " + exploitsDir(db, ""))
	return 0
}

func runStats(db *sql.DB) int {
	size := int64(0)
	if info, err := os.Stat(dbPath()); err == nil {
		size = info.Size()
	}
	fmt.Printf("index     %s (%.0f MB)\n", dbPath(), float64(size)/1e6)
	fmt.Printf("updated   %s\n", getMeta(db, "updated", "never"))
	fmt.Printf("exploits  %s\n", exploitsDir(db, ""))
	labels := map[string]string{"exploitdb": "edb", "metasploit": "msf", "nuclei": "nuclei", "github": "github"}
	type row struct {
		source string
		n      int
	}
	var list []row
	if rows, err := db.Query("SELECT source, COUNT(*) FROM exploit GROUP BY source ORDER BY 2 DESC"); err == nil {
		for rows.Next() {
			var r row
			if rows.Scan(&r.source, &r.n) == nil {
				list = append(list, r)
			}
		}
		rows.Close()
	}
	for _, r := range list {
		fmt.Printf("%-9s %s\n", labels[r.source], commas(r.n))
	}
	fmt.Printf("cves      %s\n", commas(count(db, "SELECT COUNT(*) FROM cve")))
	fmt.Printf("products  %s\n", commas(count(db, "SELECT COUNT(*) FROM product")))
	fmt.Printf("kev       %s\n", commas(count(db, "SELECT COUNT(*) FROM kev")))
	return 0
}

func useColor(o options) bool {
	if o.noColor {
		return false
	}
	if _, set := os.LookupEnv("NO_COLOR"); set {
		return false
	}
	if runtime.GOOS == "windows" { // only terminals known to understand ANSI colours
		return os.Getenv("WT_SESSION") != "" || os.Getenv("TERM") != ""
	}
	return true
}

func run(argv []string) int {
	o, err := parseArgs(argv)
	if err != nil {
		logf("gravedigger: error: %v\n(run gravedigger --help for usage)", err)
		return 2
	}
	command := "search"
	if len(o.query) > 0 && commands[o.query[0]] {
		command, o.query = o.query[0], o.query[1:]
	}
	if o.showV {
		fmt.Println("gravedigger " + version)
		return 0
	}
	color := useColor(o)
	p := painter{color && isTTY(os.Stdout)}
	if !o.quiet && !o.asJSON {
		fmt.Fprintln(os.Stderr, renderBanner(color && isTTY(os.Stderr)))
	}
	needsQuery := command == "search" || command == "get" || command == "view"
	if o.help || (needsQuery && len(o.query) == 0) {
		fmt.Print(usage + "\n")
		if o.help {
			return 0
		}
		return 2
	}

	db, err := openDB()
	if err != nil {
		logf("[!] cannot open the index at %s: %v", dbPath(), err)
		return 3
	}
	defer db.Close()

	switch command {
	case "update":
		logf("[*] refreshing index in %s", homeDir())
		updateIndex(db, o.force)
		logf("[*] done")
		return 0
	case "config":
		return runConfig(db, o)
	}
	if !isBuilt(db) {
		logf("[*] no local index yet - building it once (about 250 MB of downloads, a couple of minutes)")
		updateIndex(db, false)
		if !isBuilt(db) {
			logf("[!] the index could not be built - check your connection and run: gravedigger update")
			return 3
		}
	}
	switch command {
	case "stats":
		return runStats(db)
	case "get":
		return runGet(db, o, p)
	case "view":
		return runView(db, o, p)
	}
	return runSearch(db, o, p)
}

func main() {
	// A closed pipe (| head) should end the program quietly, as it does for any Unix tool.
	signal.Ignore(syscall.SIGPIPE)
	interrupt := make(chan os.Signal, 1)
	signal.Notify(interrupt, os.Interrupt)
	go func() {
		<-interrupt
		fmt.Fprintln(os.Stderr, "\n[!] interrupted")
		os.Exit(130)
	}()
	os.Exit(run(os.Args[1:]))
}
