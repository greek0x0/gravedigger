package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	edbCSV     = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
	githubPocs = "https://codeload.github.com/nomi-sec/PoC-in-GitHub/tar.gz/refs/heads/master"
	msfJSON    = "https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json"
	nucleiJSON = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"
	kevJSON    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	nvdFeed    = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-%s.json.gz"
)

var cveRe = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)
var cveFullRe = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

func cachePath(name string) string {
	dir := filepath.Join(homeDir(), "cache")
	os.MkdirAll(dir, 0o755)
	return filepath.Join(dir, name)
}

type exploitRow struct {
	extID, title, url, date, author, kind, platform, path string
	verified, stars                                       int
	cves                                                  []string
}

// plausible refuses a load that would gut a source (error page, truncated file); the caller rolls back.
func plausible(got, before int) error {
	if got == 0 || float64(got) < float64(before)*0.5 {
		return fmt.Errorf("only %d records where %d were expected", got, before)
	}
	return nil
}

// replaceSource swaps out everything for one source. feed calls emit for each record.
func replaceSource(tx *sql.Tx, source string, feed func(emit func(exploitRow) error) error) (int, error) {
	before := count(tx, "SELECT COUNT(*) FROM exploit WHERE source=?", source)
	if _, err := tx.Exec("DELETE FROM exploit_cve WHERE exploit_id IN (SELECT id FROM exploit WHERE source=?)", source); err != nil {
		return 0, err
	}
	if _, err := tx.Exec("DELETE FROM exploit WHERE source=?", source); err != nil {
		return 0, err
	}
	insert, err := tx.Prepare("INSERT INTO exploit(source, ext_id, title, url, date, author, type, platform, verified, stars, path) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return 0, err
	}
	defer insert.Close()
	link, err := tx.Prepare("INSERT INTO exploit_cve(exploit_id, cve) VALUES (?, ?)")
	if err != nil {
		return 0, err
	}
	defer link.Close()

	n := 0
	err = feed(func(r exploitRow) error {
		res, err := insert.Exec(source, r.extID, r.title, r.url, r.date, r.author, r.kind, r.platform, r.verified, r.stars, r.path)
		if err != nil {
			return err
		}
		id, _ := res.LastInsertId()
		seen := map[string]bool{}
		for _, cve := range r.cves {
			cve = strings.ToUpper(cve)
			if !seen[cve] {
				seen[cve] = true
				if _, err := link.Exec(id, cve); err != nil {
					return err
				}
			}
		}
		n++
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, plausible(n, before)
}

// --------------------------------------------------------------------------- loaders

func loadExploitDB(tx *sql.Tx, file string) (int, error) {
	return replaceSource(tx, "exploitdb", func(emit func(exploitRow) error) error {
		fh, err := os.Open(file)
		if err != nil {
			return err
		}
		defer fh.Close()
		reader := csv.NewReader(bufio.NewReaderSize(fh, 1<<20))
		reader.FieldsPerRecord = -1
		reader.LazyQuotes = true
		header, err := reader.Read()
		if err != nil {
			return err
		}
		col := map[string]int{}
		for i, name := range header {
			col[name] = i
		}
		for _, need := range []string{"id", "file", "description"} {
			if _, ok := col[need]; !ok {
				return fmt.Errorf("missing column %q", need)
			}
		}
		get := func(rec []string, name string) string {
			if i, ok := col[name]; ok && i < len(rec) {
				return rec[i]
			}
			return ""
		}
		for {
			rec, err := reader.Read()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			id := get(rec, "id")
			verified := 0
			if get(rec, "verified") == "1" {
				verified = 1
			}
			err = emit(exploitRow{
				extID: id, title: get(rec, "description"), date: get(rec, "date_published"),
				author: get(rec, "author"), kind: get(rec, "type"), platform: get(rec, "platform"),
				verified: verified, path: get(rec, "file"),
				url: "https://www.exploit-db.com/exploits/" + id, cves: cveRe.FindAllString(get(rec, "codes"), -1),
			})
			if err != nil {
				return err
			}
		}
	})
}

func loadMetasploit(tx *sql.Tx, file string) (int, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return 0, err
	}
	// encoding/json keeps object order only via a token walk; module order does not matter here,
	// but a stable order keeps row ids reproducible, so walk the tokens.
	type module struct {
		Name       string   `json:"name"`
		Fullname   string   `json:"fullname"`
		Type       string   `json:"type"`
		Disclosure *string  `json:"disclosure_date"`
		Author     []string `json:"author"`
		References []string `json:"references"`
		Platform   *string  `json:"platform"`
		Path       string   `json:"path"`
	}
	return replaceSource(tx, "metasploit", func(emit func(exploitRow) error) error {
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
			return fmt.Errorf("not a module list")
		}
		for dec.More() {
			if _, err := dec.Token(); err != nil { // key
				return err
			}
			var m module
			if err := dec.Decode(&m); err != nil {
				return err
			}
			if m.Type != "exploit" && m.Type != "auxiliary" {
				continue
			}
			var cves []string
			for _, ref := range m.References {
				if strings.HasPrefix(strings.ToUpper(ref), "CVE-") {
					cves = append(cves, ref)
				}
			}
			authors := m.Author
			if len(authors) > 3 {
				authors = authors[:3]
			}
			names := make([]string, len(authors))
			for i, a := range authors {
				names[i] = strings.SplitN(a, " <", 2)[0]
			}
			row := exploitRow{
				extID: m.Fullname, title: m.Name, author: strings.Join(names, ", "), kind: m.Type,
				verified: 1, path: m.Path,
				url:  "https://github.com/rapid7/metasploit-framework/blob/master" + m.Path,
				cves: cves,
			}
			if m.Disclosure != nil {
				row.date = *m.Disclosure
			}
			if m.Platform != nil {
				row.platform = strings.ToLower(*m.Platform)
			}
			if err := emit(row); err != nil {
				return err
			}
		}
		return nil
	})
}

func loadNuclei(tx *sql.Tx, file string) (int, error) {
	return replaceSource(tx, "nuclei", func(emit func(exploitRow) error) error {
		fh, err := os.Open(file)
		if err != nil {
			return err
		}
		defer fh.Close()
		scan := bufio.NewScanner(fh)
		scan.Buffer(make([]byte, 1<<20), 1<<26)
		for scan.Scan() {
			line := strings.TrimSpace(scan.Text())
			if line == "" {
				continue
			}
			var t struct {
				ID   string `json:"ID"`
				Info struct {
					Name string `json:"Name"`
				} `json:"Info"`
				FilePath string `json:"file_path"`
			}
			if err := json.Unmarshal([]byte(line), &t); err != nil {
				return err
			}
			name := t.Info.Name
			if name == "" {
				name = t.ID
			}
			err := emit(exploitRow{
				extID: t.ID, title: name, kind: "template", verified: 1, path: t.FilePath,
				url:  "https://github.com/projectdiscovery/nuclei-templates/blob/main/" + t.FilePath,
				cves: cveRe.FindAllString(t.ID, -1),
			})
			if err != nil {
				return err
			}
		}
		return scan.Err()
	})
}

func loadGithub(tx *sql.Tx, file string) (int, error) {
	return replaceSource(tx, "github", func(emit func(exploitRow) error) error {
		fh, err := os.Open(file)
		if err != nil {
			return err
		}
		defer fh.Close()
		gz, err := gzip.NewReader(fh)
		if err != nil {
			return err
		}
		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			name := path.Base(hdr.Name)
			if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix(name, ".json") || !cveFullRe.MatchString(strings.TrimSuffix(name, ".json")) {
				continue
			}
			var repos []struct {
				FullName    string  `json:"full_name"`
				Description *string `json:"description"`
				CreatedAt   string  `json:"created_at"`
				Stars       int     `json:"stargazers_count"`
				HTMLURL     string  `json:"html_url"`
				Owner       struct {
					Login string `json:"login"`
				} `json:"owner"`
			}
			if json.NewDecoder(tr).Decode(&repos) != nil {
				continue
			}
			cve := strings.TrimSuffix(name, ".json")
			for _, repo := range repos {
				title := repo.FullName
				if repo.Description != nil {
					if desc := strings.TrimSpace(*repo.Description); desc != "" {
						title += " — " + desc
					}
				}
				date := repo.CreatedAt
				if len(date) > 10 {
					date = date[:10]
				}
				err := emit(exploitRow{
					extID: repo.FullName, title: title, date: date, author: repo.Owner.Login, kind: "poc",
					stars: repo.Stars, url: repo.HTMLURL, cves: []string{cve},
				})
				if err != nil {
					return err
				}
			}
		}
	})
}

func loadKEV(tx *sql.Tx, file string) (int, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return 0, err
	}
	var data struct {
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Added      string `json:"dateAdded"`
			Name       string `json:"vulnerabilityName"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		return 0, err
	}
	if err := plausible(len(data.Vulnerabilities), count(tx, "SELECT COUNT(*) FROM kev")); err != nil {
		return 0, err
	}
	if _, err := tx.Exec("DELETE FROM kev"); err != nil {
		return 0, err
	}
	for _, v := range data.Vulnerabilities {
		if _, err := tx.Exec("INSERT OR REPLACE INTO kev(cve, added, name, ransomware) VALUES (?,?,?,?)",
			strings.ToUpper(v.CVE), v.Added, v.Name, v.Ransomware); err != nil {
			return 0, err
		}
	}
	return len(data.Vulnerabilities), nil
}

// --------------------------------------------------------------------------- NVD

type nvdMetric struct {
	BaseSeverity string `json:"baseSeverity"`
	CvssData     struct {
		BaseScore    *float64 `json:"baseScore"`
		BaseSeverity string   `json:"baseSeverity"`
	} `json:"cvssData"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	VulnStatus   string `json:"vulnStatus"`
	Published    string `json:"published"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics        map[string][]nvdMetric `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			CpeMatch []struct {
				Vulnerable bool    `json:"vulnerable"`
				Criteria   string  `json:"criteria"`
				VSI        *string `json:"versionStartIncluding"`
				VSE        *string `json:"versionStartExcluding"`
				VEI        *string `json:"versionEndIncluding"`
				VEE        *string `json:"versionEndExcluding"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

// splitCPE splits on ':' but not on an escaped '\:'.
func splitCPE(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ':' && (i == 0 || s[i-1] != '\\') {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

func cleanCPE(v string) string {
	if v == "*" || v == "-" {
		return ""
	}
	return strings.ReplaceAll(v, `\`, "")
}

func nvdScore(metrics map[string][]nvdMetric) (*float64, string) {
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		for _, m := range metrics[key] {
			if m.CvssData.BaseScore != nil {
				sev := m.CvssData.BaseSeverity
				if sev == "" {
					sev = m.BaseSeverity
				}
				return m.CvssData.BaseScore, strings.ToUpper(sev)
			}
		}
	}
	return nil, ""
}

type productKey struct{ vendor, product string }

func loadNVD(tx *sql.Tx, file, feed string, products map[productKey]int64) (int, error) {
	before := count(tx, "SELECT COUNT(*) FROM cve WHERE feed=?", feed)
	if _, err := tx.Exec("DELETE FROM cpe WHERE feed=?", feed); err != nil {
		return 0, err
	}
	if _, err := tx.Exec("DELETE FROM cve WHERE feed=?", feed); err != nil {
		return 0, err
	}
	fh, err := os.Open(file)
	if err != nil {
		return 0, err
	}
	defer fh.Close()
	gz, err := gzip.NewReader(bufio.NewReaderSize(fh, 1<<20))
	if err != nil {
		return 0, err
	}
	dec := json.NewDecoder(bufio.NewReaderSize(gz, 1<<20))

	// Walk to the "vulnerabilities" array, then decode one record at a time.
	depth, found := 0, false
	for !found {
		tok, err := dec.Token()
		if err != nil {
			return 0, fmt.Errorf("no vulnerabilities array (%v)", err)
		}
		switch v := tok.(type) {
		case json.Delim:
			if v == '{' || v == '[' {
				depth++
			} else {
				depth--
			}
		case string:
			if depth == 1 && v == "vulnerabilities" {
				if tok, err := dec.Token(); err != nil || tok != json.Delim('[') {
					return 0, fmt.Errorf("vulnerabilities is not an array")
				}
				found = true
			}
		}
	}

	insCVE, err := tx.Prepare("INSERT OR REPLACE INTO cve(id, feed, description, published, cvss, severity) VALUES (?,?,?,?,?,?)")
	if err != nil {
		return 0, err
	}
	defer insCVE.Close()
	insCPE, err := tx.Prepare("INSERT INTO cpe VALUES (?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return 0, err
	}
	defer insCPE.Close()

	type cpeRow struct {
		pid                              int64
		version, upd, vsi, vse, vei, vee string
		n                                [4]bool
	}
	deref := func(p *string) (string, bool) {
		if p == nil {
			return "", false
		}
		return *p, true
	}
	n := 0
	for dec.More() {
		var item struct {
			CVE nvdCVE `json:"cve"`
		}
		if err := dec.Decode(&item); err != nil {
			return 0, err
		}
		cve := item.CVE
		if cve.VulnStatus == "Rejected" || cve.ID == "" {
			continue
		}
		desc := ""
		for _, d := range cve.Descriptions {
			if d.Lang == "en" {
				desc = d.Value
				break
			}
		}
		score, severity := nvdScore(cve.Metrics)
		published := cve.Published
		if len(published) > 10 {
			published = published[:10]
		}
		var cvss any
		if score != nil {
			cvss = *score
		}
		res, err := insCVE.Exec(strings.ToUpper(cve.ID), feed, desc, published, cvss, severity)
		if err != nil {
			return 0, err
		}
		rid, _ := res.LastInsertId()
		seen := map[cpeRow]bool{}
		for _, config := range cve.Configurations {
			for _, node := range config.Nodes {
				for _, m := range node.CpeMatch {
					if !m.Vulnerable {
						continue
					}
					parts := splitCPE(m.Criteria)
					if len(parts) < 7 {
						continue
					}
					key := productKey{parts[3], parts[4]}
					pid, ok := products[key]
					if !ok {
						if _, err := tx.Exec("INSERT OR IGNORE INTO product(vendor, product) VALUES (?, ?)", key.vendor, key.product); err != nil {
							return 0, err
						}
						if err := tx.QueryRow("SELECT id FROM product WHERE vendor=? AND product=?", key.vendor, key.product).Scan(&pid); err != nil {
							return 0, err
						}
						products[key] = pid
					}
					row := cpeRow{pid: pid, version: cleanCPE(parts[5]), upd: cleanCPE(parts[6])}
					row.vsi, row.n[0] = deref(m.VSI)
					row.vse, row.n[1] = deref(m.VSE)
					row.vei, row.n[2] = deref(m.VEI)
					row.vee, row.n[3] = deref(m.VEE)
					if seen[row] {
						continue
					}
					seen[row] = true
					null := func(s string, ok bool) any {
						if !ok {
							return nil
						}
						return s
					}
					if _, err := insCPE.Exec(pid, rid, feed, row.version, row.upd, null(row.vsi, row.n[0]),
						null(row.vse, row.n[1]), null(row.vei, row.n[2]), null(row.vee, row.n[3])); err != nil {
						return 0, err
					}
				}
			}
		}
		n++
	}
	return n, plausible(n, before)
}

// --------------------------------------------------------------------------- update

type simpleSource struct {
	key, label, url, file string
	load                  func(*sql.Tx, string) (int, error)
}

var simpleSources = []simpleSource{
	{"exploitdb", "Exploit-DB", edbCSV, "exploitdb.csv", loadExploitDB},
	{"metasploit", "Metasploit modules", msfJSON, "metasploit.json", loadMetasploit},
	{"nuclei", "Nuclei CVE templates", nucleiJSON, "nuclei.json", loadNuclei},
	{"github", "PoC-in-GitHub", githubPocs, "github-pocs.tar.gz", loadGithub},
	{"kev", "CISA KEV", kevJSON, "kev.json", loadKEV},
}

// inTx runs fn in a transaction: commit on success, roll back on any error.
func inTx(db *sql.DB, fn func(*sql.Tx) error) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		tx.Rollback()
		return err
	}
	return tx.Commit()
}

func commas(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func syncSource(db *sql.DB, src simpleSource, force bool) bool {
	file := cachePath(src.file)
	etag := ""
	if !force {
		etag = getMeta(db, "etag:"+src.key, "")
	}
	status, newEtag, err := download(src.url, file, etag)
	if err != nil { // keep going: one dead mirror must not block the rest
		logf("  [!] %-22s download failed (%v) - keeping existing data", src.label, err)
		return false
	}
	switch status {
	case "unchanged":
		logf("  [=] %-22s up to date", src.label)
		return false
	case "missing":
		logf("  [!] %-22s not found at source", src.label)
		return false
	}
	defer os.Remove(file)
	n := 0
	err = inTx(db, func(tx *sql.Tx) error {
		var lerr error
		if n, lerr = src.load(tx, file); lerr != nil {
			return lerr
		}
		return setMeta(tx, "etag:"+src.key, newEtag)
	})
	if err != nil { // corrupt or reshaped file: rolled back, keep what we had
		logf("  [!] %-22s could not be read (%v) - keeping existing data", src.label, err)
		return false
	}
	logf("  [+] %-22s %s records", src.label, commas(n))
	return true
}

func loadProducts(db *sql.DB) map[productKey]int64 {
	products := map[productKey]int64{}
	rows, err := db.Query("SELECT id, vendor, product FROM product")
	if err != nil {
		return products
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var k productKey
		if rows.Scan(&id, &k.vendor, &k.product) == nil {
			products[k] = id
		}
	}
	return products
}

func updateIndex(db *sql.DB, force bool) {
	changed := false
	for _, src := range simpleSources {
		if syncSource(db, src, force) && src.key != "kev" {
			changed = true
		}
	}

	var years []string
	for y := 2002; y <= time.Now().Year(); y++ {
		years = append(years, fmt.Sprint(y))
	}
	type result struct {
		status, etag string
		err          error
	}
	results := make([]chan result, len(years))
	slots := make(chan struct{}, 4)
	for i, year := range years {
		results[i] = make(chan result, 1)
		etag := ""
		if !force {
			etag = getMeta(db, "etag:nvd-"+year, "")
		}
		go func(i int, year, etag string) {
			slots <- struct{}{}
			defer func() { <-slots }()
			status, newEtag, err := download(fmt.Sprintf(nvdFeed, year), cachePath("nvd-"+year+".json.gz"), etag)
			results[i] <- result{status, newEtag, err}
		}(i, year, etag)
	}
	products := loadProducts(db)
	fresh, failed := 0, 0
	for i, year := range years {
		r := <-results[i]
		label := "NVD " + year
		if r.err != nil {
			failed++
			logf("  [!] %-22s error: %v - keeping existing data", label, r.err)
			continue
		}
		if r.status != "ok" {
			continue
		}
		file := cachePath("nvd-" + year + ".json.gz")
		n := 0
		err := inTx(db, func(tx *sql.Tx) error {
			var lerr error
			if n, lerr = loadNVD(tx, file, year, products); lerr != nil {
				return lerr
			}
			return setMeta(tx, "etag:nvd-"+year, r.etag)
		})
		os.Remove(file)
		if err != nil {
			failed++
			logf("  [!] %-22s could not be read (%v) - keeping existing data", label, err)
			products = loadProducts(db) // ids from the rolled-back load are gone
			continue
		}
		fresh++
		logf("  [+] %-22s %s CVEs", label, commas(n))
	}
	if fresh == 0 && failed == 0 {
		logf("  [=] %-22s up to date", "NVD feeds")
	}

	if changed {
		inTx(db, func(tx *sql.Tx) error {
			if _, err := tx.Exec("DELETE FROM exploit_fts"); err != nil {
				return err
			}
			_, err := tx.Exec("INSERT INTO exploit_fts(rowid, title) SELECT id, title FROM exploit")
			return err
		})
	}
	setMeta(db, "updated", time.Now().Format("2006-01-02 15:04"))
	db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
}
