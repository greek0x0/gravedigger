package main

import (
	"database/sql"
	"regexp"
	"sort"
	"strings"
)

// Query engine: product/version -> CVEs -> exploits, entirely against the local index.

// Names people type (and banners print) that differ from the NVD product name.
var aliases = map[string][][2]string{
	"apache":        {{"apache", "http_server"}},
	"apache httpd":  {{"apache", "http_server"}},
	"httpd":         {{"apache", "http_server"}},
	"iis":           {{"microsoft", "internet_information_services"}, {"microsoft", "internet_information_server"}, {"microsoft", "iis"}},
	"microsoft iis": {{"microsoft", "internet_information_services"}, {"microsoft", "internet_information_server"}, {"microsoft", "iis"}},
	"linux kernel":  {{"linux", "linux_kernel"}},
	"kernel":        {{"linux", "linux_kernel"}},
	"ssh":           {{"openbsd", "openssh"}},
	"bind":          {{"isc", "bind"}},
	"tomcat":        {{"apache", "tomcat"}},
	"struts":        {{"apache", "struts"}},
	"log4j":         {{"apache", "log4j"}},
	"exchange":      {{"microsoft", "exchange_server"}},
	"smb":           {{"samba", "samba"}},
}

// trust says how far a source is trusted, highest first. It drives the order of everything shown.
//
//	5  Exploit-DB, verified by its maintainers
//	4  Metasploit module (Rapid7, reviewed and tested)
//	3  Exploit-DB, not verified
//	2  Nuclei template (detection, community reviewed)
//	1  GitHub PoC (anyone can publish; unvetted)
func trust(e *exploit) int {
	switch e.Source {
	case "exploitdb":
		if e.Verified != 0 {
			return 5
		}
		return 3
	case "metasploit":
		return 4
	case "nuclei":
		return 2
	}
	return 1
}

// How well the evidence ties a CVE to the searched version, highest first.
const (
	tierConfirmed     = 6 // NVD's version data and a trusted exploit title agree
	tierNVDOnly       = 5
	tierTitleVerified = 4 // only an Exploit-DB verified title says so
	tierTitleOnly     = 3
	tierOpenRange     = 2
	tierAllVersions   = 1
	tierDirect        = -1 // looked up by CVE id
)

func (g *group) tier() int {
	if g.Direct {
		return tierDirect
	}
	switch {
	case g.NVD == 3 && g.Title == 3 && g.TitleTrust >= 3:
		return tierConfirmed
	case g.NVD == 3:
		return tierNVDOnly
	case g.Title == 3:
		if g.TitleTrust == 5 {
			return tierTitleVerified
		}
		return tierTitleOnly
	case g.NVD == 2 || g.Title == 2:
		return tierOpenRange
	case g.NVD == 1:
		return tierAllVersions
	}
	return 0
}

type segment struct {
	Terms   []string
	Version string // "" = none
}

var (
	parenRe      = regexp.MustCompile(`\([^()]*\)`)
	versionAhead = regexp.MustCompile(`^v?\d+\.`)
	hasWordRe    = regexp.MustCompile(`[\p{L}\p{N}_]`)
	trailWildRe  = regexp.MustCompile(`(\.[x*])+$`)
	pieceSplitRe = regexp.MustCompile(`[^\p{L}\p{N}]+`)
)

const junk = ".,;:*()[]{}\"'<>"

// parseQuery splits free text into product/version pairs.
//
// It handles service banners such as "Apache/1.3.20 (Unix) mod_ssl/2.8.4 OpenSSL/0.9.6b".
// Once a pair has been read, trailing words with no version ("Server", "Ubuntu") are
// banner noise and are dropped.
func parseQuery(words []string) []segment {
	text := strings.Join(words, " ")
	for {
		stripped := parenRe.ReplaceAllString(text, " ")
		if stripped == text {
			break
		}
		text = stripped
	}
	// "name/1.2", "name-1.2", "name_1.2", "name:1.2" -> "name 1.2"
	b := []byte(text)
	for i := 1; i < len(b); i++ {
		if strings.IndexByte("/:_-", b[i]) >= 0 && isLetter(b[i-1]) && versionAhead.Match(b[i+1:]) {
			b[i] = ' '
		}
	}
	var segments []segment
	var terms []string
	for _, tok := range strings.Fields(string(b)) {
		tok = strings.Trim(tok, junk)
		if !hasWordRe.MatchString(tok) {
			continue
		}
		m := queryVersionRe.FindStringSubmatch(tok)
		if m != nil && len(terms) > 0 {
			version := trailWildRe.ReplaceAllString(strings.ToLower(m[1]), "") // nmap style "3.x"
			segments = append(segments, segment{terms, version})
			terms = nil
		} else if m == nil || len(segments) == 0 {
			terms = append(terms, strings.ToLower(tok))
		}
	}
	if len(terms) > 0 && len(segments) == 0 {
		segments = append(segments, segment{terms, ""})
	}
	return segments
}

func pieces(text string) []string {
	var out []string
	for _, p := range pieceSplitRe.Split(strings.ToLower(text), -1) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

type productHit struct {
	quality int
	name    string
}

// findProducts maps free-text terms onto NVD (vendor, product) pairs.
func findProducts(db *sql.DB, terms []string, wide bool) (map[int64]productHit, []int64) {
	var toks []string
	for _, t := range terms {
		toks = append(toks, pieces(t)...)
	}
	found := map[int64]productHit{}
	var order []int64
	if len(toks) == 0 {
		return found, order
	}
	put := func(id int64, hit productHit) {
		if old, ok := found[id]; !ok {
			order = append(order, id)
			found[id] = hit
		} else if hit.quality > old.quality {
			found[id] = hit
		}
	}
	for _, pair := range aliases[strings.Join(toks, " ")] {
		var id int64
		if db.QueryRow("SELECT id FROM product WHERE vendor=? AND product=?", pair[0], pair[1]).Scan(&id) == nil {
			put(id, productHit{3, pair[0] + ":" + pair[1]})
		}
	}
	clauses := make([]string, len(toks))
	args := make([]any, len(toks))
	for i, t := range toks {
		clauses[i] = "(vendor || ' ' || product) LIKE ?"
		args[i] = "%" + t + "%"
	}
	rows, err := db.Query("SELECT id, vendor, product FROM product WHERE "+strings.Join(clauses, " AND "), args...)
	if err == nil {
		joined := strings.Join(toks, "")
		for rows.Next() {
			var id int64
			var vendor, product string
			if rows.Scan(&id, &vendor, &product) != nil {
				continue
			}
			ptoks, vtoks := pieces(product), pieces(vendor)
			allIn := func(list []string) bool {
				for _, t := range toks {
					if !contains(list, t) {
						return false
					}
				}
				return true
			}
			anyInProduct := false
			for _, t := range toks {
				if contains(ptoks, t) {
					anyInProduct = true
				}
			}
			quality := 0
			switch {
			case strings.Join(ptoks, "") == joined:
				quality = 3
			case allIn(ptoks):
				quality = 2
			case allIn(append(append([]string{}, ptoks...), vtoks...)) && anyInProduct:
				quality = 2
			case allIn(vtoks):
				quality = 1
			default:
				continue
			}
			put(id, productHit{quality, vendor + ":" + product})
		}
		rows.Close()
	}
	if len(found) > 0 && !wide {
		best := 0
		for _, hit := range found {
			if hit.quality > best {
				best = hit.quality
			}
		}
		var kept []int64
		for _, id := range order {
			if found[id].quality == best {
				kept = append(kept, id)
			} else {
				delete(found, id)
			}
		}
		order = kept
	}
	return found, order
}

type exploit struct {
	ID       int64
	Source   string
	ExtID    string
	Title    string
	URL      string
	Date     string
	Author   string
	Type     string
	Platform string
	Verified int
	Stars    int
	Path     string
}

const exploitCols = `e.id, e.source, COALESCE(e.ext_id,''), COALESCE(e.title,''), COALESCE(e.url,''), COALESCE(e.date,''),
	COALESCE(e.author,''), COALESCE(e.type,''), COALESCE(e.platform,''), COALESCE(e.verified,0), COALESCE(e.stars,0), COALESCE(e.path,'')`

func (e *exploit) dest() []any {
	return []any{&e.ID, &e.Source, &e.ExtID, &e.Title, &e.URL, &e.Date, &e.Author, &e.Type, &e.Platform, &e.Verified, &e.Stars, &e.Path}
}

type group struct {
	CVE         string
	Quality     int
	Strength    int
	NVD         int  // strength of the NVD version match (0 = none)
	Title       int  // strength of the best exploit-title match (0 = none)
	TitleTrust  int  // trust of the source behind that title
	Direct      bool // looked up by CVE id
	Product     string
	Matched     map[int64]bool
	Exploits    map[int64]*exploit
	Description string
	Published   string
	CVSS        *float64
	Severity    string
	KEV         string
	Ransomware  bool
}

func newGroup(cve string) *group {
	return &group{CVE: cve, Matched: map[int64]bool{}, Exploits: map[int64]*exploit{}}
}

// groupSet keeps groups in first-seen order.
type groupSet struct {
	byCVE map[string]*group
	order []string
}

func (s *groupSet) get(cve string) *group {
	if g, ok := s.byCVE[cve]; ok {
		return g
	}
	g := newGroup(cve)
	s.byCVE[cve] = g
	s.order = append(s.order, cve)
	return g
}

// cvesByCPE finds CVEs whose NVD configuration covers `version` of the given products.
func cvesByCPE(db *sql.DB, products map[int64]productHit, order []int64, version string, set *groupSet) {
	for _, batch := range chunk(order, 400) {
		rows, err := db.Query(`SELECT c.product_id, v.id, COALESCE(c.version,''), COALESCE(c.upd,''), COALESCE(c.vsi,''),
			COALESCE(c.vse,''), COALESCE(c.vei,''), COALESCE(c.vee,'')
			FROM cpe c JOIN cve v ON v.rid = c.cve_rid WHERE c.product_id IN (`+marks(len(batch))+`)`, anyArgs(batch)...)
		if err != nil {
			continue
		}
		for rows.Next() {
			var pid int64
			var cve, ver, upd, vsi, vse, vei, vee string
			if rows.Scan(&pid, &cve, &ver, &upd, &vsi, &vse, &vei, &vee) != nil {
				continue
			}
			strength := 0
			switch {
			case version == "":
				strength = 3
			case ver != "":
				if !(sameVersion(version, ver) || (upd != "" && vcmp(version, ver+upd) == 0)) {
					continue
				}
				strength = 3
			case vsi != "" || vse != "" || vei != "" || vee != "":
				if !inRange(version, vsi, vse, vei, vee) {
					continue
				}
				end := vei
				if end == "" {
					end = vee
				}
				if vsi != "" || vse != "" || sameMajor(end, version) {
					strength = 3
				} else {
					strength = 2 // open-ended range from another major version
				}
			default:
				strength = 1 // "all versions" entry: plausible, not confirmed
			}
			hit := products[pid]
			g, seen := set.byCVE[cve]
			if !seen {
				g = set.get(cve)
			}
			if !seen || hit.quality > g.Quality || (hit.quality == g.Quality && strength > g.Strength) {
				g.Quality, g.Strength, g.NVD, g.Product = hit.quality, strength, strength, hit.name
			}
		}
		rows.Close()
	}
}

type titleHit struct {
	e        *exploit
	strength int
}

// exploitsByTitle is a keyword search over exploit titles. With a version, it keeps only titles
// whose version/range covers it. GitHub repo descriptions are free text, so they are only
// trusted for versionless searches.
func exploitsByTitle(db *sql.DB, terms []string, version string) []titleHit {
	var phrases []string
	for _, t := range terms {
		if len(pieces(t)) > 0 {
			phrases = append(phrases, `"`+strings.ReplaceAll(t, `"`, "")+`"`)
		}
	}
	if len(phrases) == 0 {
		return nil
	}
	rows, err := db.Query(`SELECT `+exploitCols+` FROM exploit_fts f JOIN exploit e ON e.id = f.rowid
		WHERE exploit_fts MATCH ? LIMIT 20000`, strings.Join(phrases, " AND "))
	if err != nil {
		return nil
	}
	defer rows.Close()
	var hits []titleHit
	for rows.Next() {
		e := &exploit{}
		if rows.Scan(e.dest()...) != nil {
			continue
		}
		if version == "" {
			hits = append(hits, titleHit{e, 3})
		} else if e.Source != "github" {
			if s := titleMatch(e.Title, version, terms); s > 0 {
				hits = append(hits, titleHit{e, s + 1})
			}
		}
	}
	return hits
}

// attach loads CVE details, KEV flags and every known exploit for the CVEs in the set.
func attach(db *sql.DB, set *groupSet) {
	for _, batch := range chunk(set.order, 500) {
		in, args := marks(len(batch)), anyArgs(batch)
		if rows, err := db.Query(`SELECT id, COALESCE(description,''), COALESCE(published,''), cvss, COALESCE(severity,'')
			FROM cve WHERE id IN (`+in+`)`, args...); err == nil {
			for rows.Next() {
				var id, desc, published, severity string
				var cvss sql.NullFloat64
				if rows.Scan(&id, &desc, &published, &cvss, &severity) == nil {
					g := set.byCVE[id]
					g.Description, g.Published, g.Severity = desc, published, severity
					if cvss.Valid {
						v := cvss.Float64
						g.CVSS = &v
					}
				}
			}
			rows.Close()
		}
		if rows, err := db.Query(`SELECT cve, COALESCE(added,''), COALESCE(ransomware,'') FROM kev WHERE cve IN (`+in+`)`, args...); err == nil {
			for rows.Next() {
				var cve, added, ransom string
				if rows.Scan(&cve, &added, &ransom) == nil {
					g := set.byCVE[cve]
					g.KEV, g.Ransomware = added, strings.ToLower(ransom) == "known"
				}
			}
			rows.Close()
		}
		if rows, err := db.Query(`SELECT x.cve, `+exploitCols+` FROM exploit_cve x JOIN exploit e ON e.id = x.exploit_id
			WHERE x.cve IN (`+in+`)`, args...); err == nil {
			for rows.Next() {
				var cve string
				e := &exploit{}
				if rows.Scan(append([]any{&cve}, e.dest()...)...) == nil {
					set.byCVE[cve].Exploits[e.ID] = e
				}
			}
			rows.Close()
		}
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// exploitTrust returns the trust of the group's best exploit and the sum of its top four.
func (g *group) exploitTrust() (best, sum int) {
	var levels []int
	for _, e := range g.Exploits {
		levels = append(levels, trust(e))
	}
	sort.Sort(sort.Reverse(sort.IntSlice(levels)))
	for i := 0; i < len(levels) && i < 4; i++ {
		sum += levels[i]
	}
	if len(levels) > 0 {
		best = levels[0]
	}
	return best, sum
}

type rank struct{ tier, best, sum int }

// outranks puts the most trustworthy first: how sure the match is, then how trusted its best
// exploit is, then KEV, CVSS and recency.
func outranks(a, b *group, ra, rb rank) bool {
	cvss := func(g *group) float64 {
		if g.CVSS == nil {
			return 0
		}
		return *g.CVSS
	}
	switch {
	case a.Quality != b.Quality:
		return a.Quality > b.Quality
	case ra.tier != rb.tier:
		return ra.tier > rb.tier
	case ra.best != rb.best:
		return ra.best > rb.best
	case (a.KEV != "") != (b.KEV != ""):
		return a.KEV != ""
	case ra.sum != rb.sum:
		return ra.sum > rb.sum
	case cvss(a) != cvss(b):
		return cvss(a) > cvss(b)
	case a.Published != b.Published:
		return a.Published > b.Published
	}
	return a.CVE > b.CVE
}

type searchResult struct {
	Groups   []*group
	Orphans  []*exploit // exploits with no CVE
	Products []string
}

func search(db *sql.DB, terms []string, version string, wide bool) searchResult {
	products, order := findProducts(db, terms, wide)
	set := &groupSet{byCVE: map[string]*group{}}
	if len(products) <= 400 {
		cvesByCPE(db, products, order, version, set)
	}

	hits := exploitsByTitle(db, terms, version)
	ids := make([]int64, len(hits))
	for i, h := range hits {
		ids[i] = h.e.ID
	}
	linked := map[int64][]string{}
	for _, batch := range chunk(ids, 500) {
		rows, err := db.Query("SELECT exploit_id, cve FROM exploit_cve WHERE exploit_id IN ("+marks(len(batch))+")", anyArgs(batch)...)
		if err != nil {
			continue
		}
		for rows.Next() {
			var id int64
			var cve string
			if rows.Scan(&id, &cve) == nil {
				linked[id] = append(linked[id], cve)
			}
		}
		rows.Close()
	}
	var orphans []*exploit
	for _, h := range hits {
		cves, ok := linked[h.e.ID]
		if !ok {
			orphans = append(orphans, h.e)
			continue
		}
		for _, cve := range cves {
			g := set.get(cve)
			g.Matched[h.e.ID] = true
			quality := 3 // a repo that merely mentions the keyword is weaker than a curated title
			if h.e.Source == "github" {
				quality = 2
			}
			if quality > g.Quality {
				g.Quality = quality
			}
			if h.strength > g.Strength {
				g.Strength = h.strength
			}
			if t := trust(h.e); h.strength > g.Title {
				g.Title, g.TitleTrust = h.strength, t
			} else if h.strength == g.Title && t > g.TitleTrust {
				g.TitleTrust = t
			}
		}
	}

	attach(db, set)
	groups := make([]*group, len(set.order))
	ranks := map[*group]rank{}
	for i, cve := range set.order {
		g := set.byCVE[cve]
		best, sum := g.exploitTrust()
		groups[i], ranks[g] = g, rank{g.tier(), best, sum}
	}
	sort.SliceStable(groups, func(i, j int) bool { return outranks(groups[i], groups[j], ranks[groups[i]], ranks[groups[j]]) })
	sort.SliceStable(orphans, func(i, j int) bool {
		a, b := orphans[i], orphans[j]
		if trust(a) != trust(b) {
			return trust(a) > trust(b)
		}
		if a.Date != b.Date {
			return a.Date > b.Date
		}
		return a.ID > b.ID
	})
	seen := map[string]bool{}
	var names []string
	for _, hit := range products {
		if !seen[hit.name] {
			seen[hit.name] = true
			names = append(names, hit.name)
		}
	}
	sort.Strings(names)
	return searchResult{groups, orphans, names}
}

func lookupCVE(db *sql.DB, cve string) *group {
	cve = strings.ToUpper(cve)
	set := &groupSet{byCVE: map[string]*group{}}
	g := set.get(cve)
	g.Quality, g.Strength, g.NVD, g.Direct = 3, 3, 3, true
	attach(db, set)
	var names []string
	if rows, err := db.Query(`SELECT DISTINCT p.vendor || ':' || p.product FROM cpe c JOIN product p ON p.id = c.product_id
		JOIN cve v ON v.rid = c.cve_rid WHERE v.id = ? ORDER BY 1`, cve); err == nil {
		for rows.Next() {
			var name string
			if rows.Scan(&name) == nil {
				names = append(names, name)
			}
		}
		rows.Close()
	}
	if len(names) > 4 {
		g.Product = strings.Join(names[:4], ", ") + " +" + itoa(len(names)-4) + " more"
	} else {
		g.Product = strings.Join(names, ", ")
	}
	return g
}

func sortedExploits(g *group) []*exploit {
	list := make([]*exploit, 0, len(g.Exploits))
	for _, e := range g.Exploits {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		ma, mb := g.Matched[a.ID], g.Matched[b.ID]
		switch {
		case trust(a) != trust(b):
			return trust(a) > trust(b)
		case ma != mb:
			return ma
		case a.Stars != b.Stars:
			return a.Stars > b.Stars
		case a.Date != b.Date:
			return a.Date > b.Date
		}
		return a.ID > b.ID
	})
	return list
}
