package main

import (
	"regexp"
	"strings"
)

// Version comparison and version-range matching.
//
// This is what plain keyword search lacks: "mod_ssl 2.8.4" has to match a title
// that only says "mod_ssl < 2.8.7", and a CPE range that ends at 2.8.7.

// part is one component of a version. kind: 1 number, 0 letters, -1 pre-release tag.
type part struct {
	kind int
	num  string // digits without leading zeros (compared by length, then text, so any size works)
	text string
}

var (
	partRe         = regexp.MustCompile(`\d+|[a-z]+`)
	queryVersionRe = regexp.MustCompile(`(?i)^v?(\d+(?:\.[0-9a-z]+)+(?:[-_+~][0-9a-z.]+)?)$`)
	wildRe         = regexp.MustCompile(`(?i)\.(?:x|\*)`)
	nameSplitRe    = regexp.MustCompile(`[_\-\s]+`)
)

var prerelease = map[string]bool{"rc": true, "beta": true, "alpha": true, "pre": true, "dev": true, "m": true, "snapshot": true}

// endMark sorts above pre-release tags, below letters and numbers.
var endMark = part{kind: 0}

func parts(version string) []part {
	var out []part
	for _, p := range partRe.FindAllString(strings.ToLower(version), -1) {
		switch {
		case p[0] >= '0' && p[0] <= '9':
			n := strings.TrimLeft(p, "0")
			out = append(out, part{kind: 1, num: n})
		case prerelease[p]:
			out = append(out, part{kind: -1, text: p})
		default:
			out = append(out, part{kind: 0, text: p})
		}
	}
	return out
}

func cmpPart(a, b part) int {
	if a.kind != b.kind {
		if a.kind < b.kind {
			return -1
		}
		return 1
	}
	if len(a.num) != len(b.num) {
		if len(a.num) < len(b.num) {
			return -1
		}
		return 1
	}
	if c := strings.Compare(a.num, b.num); c != 0 {
		return c
	}
	return strings.Compare(a.text, b.text)
}

// cmpParts compares lexicographically; a strict prefix sorts first.
func cmpParts(a, b []part) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := cmpPart(a[i], b[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

func eqParts(a, b []part) bool { return cmpParts(a, b) == 0 }

func isZero(p part) bool { return p.kind == 1 && p.num == "" }

// vkey gives a comparable key: 1.0rc1 < 1.0 = 1.0.0 < 1.0a < 1.0.1 < 1.10
func vkey(version string) []part {
	ps := parts(version)
	n := 0
	for n < len(ps) && ps[n].kind == 1 {
		n++
	}
	head := n
	for head > 1 && isZero(ps[head-1]) {
		head-- // 1.0 == 1.0.0, and 1.0rc1 still sorts below 1.0
	}
	key := make([]part, 0, len(ps)+1)
	key = append(key, ps[:head]...)
	key = append(key, ps[n:]...)
	return append(key, endMark)
}

func vcmp(a, b string) int { return cmpParts(vkey(a), vkey(b)) }

// isPrefix: 2.2 covers 2.2.8 and 7.2 covers 7.2p1, but 1.3.5 does not cover 1.3.5a (a later release).
func isPrefix(short, full string) bool {
	a, b := parts(short), parts(full)
	if len(a) > len(b) || !eqParts(a, b[:len(a)]) {
		return false
	}
	if len(a) == len(b) {
		return true
	}
	next := b[len(a)]
	return next.kind == 1 || (next.kind == 0 && next.text == "p")
}

// sameVersion: equal, or one is a less specific form of the other (2.2 ~ 2.2.8).
func sameVersion(query, version string) bool {
	return vcmp(query, version) == 0 || isPrefix(query, version) || isPrefix(version, query)
}

func firstN(ps []part, n int) []part {
	if len(ps) > n {
		return ps[:n]
	}
	return ps
}

func sameMajor(a, b string) bool { return eqParts(firstN(parts(a), 1), firstN(parts(b), 1)) }

func inRange(query, startInc, startExc, endInc, endExc string) bool {
	if startInc != "" && vcmp(query, startInc) < 0 {
		return false
	}
	if startExc != "" && vcmp(query, startExc) <= 0 {
		return false
	}
	if endInc != "" && vcmp(query, endInc) > 0 {
		return false
	}
	if endExc != "" && vcmp(query, endExc) >= 0 {
		return false
	}
	return true
}

// --------------------------------------------------------------------------- titles

type token struct {
	kind string // ver | op | sep | word
	text string
}

func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isLetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

// isWord treats non-ASCII bytes as word characters, like a Unicode-aware \w.
func isWord(c byte) bool { return isDigit(c) || isLetter(c) || c == '_' || c >= 0x80 }

var versionSuffixes = []string{"rc", "beta", "alpha", "pre", "p"}

// matchVersion returns the end of a version starting at i (e.g. 2.8.7, 1.3.x, v2.0, 3.0.25rc3), or -1.
// A version cannot start inside a word or right after a dot, and cannot run into a word character.
func matchVersion(s string, i int) int {
	if i > 0 && (isWord(s[i-1]) || s[i-1] == '.') {
		return -1
	}
	j := i
	if j < len(s) && (s[j] == 'v' || s[j] == 'V') {
		j++
	}
	if j >= len(s) || !isDigit(s[j]) {
		return -1
	}
	for j < len(s) && isDigit(s[j]) {
		j++
	}
	var ends []int // position after each ".component"
	for j+1 < len(s) && s[j] == '.' {
		k := j + 1
		if isDigit(s[k]) {
			for k < len(s) && isDigit(s[k]) {
				k++
			}
		} else if s[k] == 'x' || s[k] == 'X' || s[k] == '*' {
			k++
		} else {
			break
		}
		ends = append(ends, k)
		j = k
	}
	clear := func(p int) bool { return p >= len(s) || !isWord(s[p]) }
	for n := len(ends) - 1; n >= 0; n-- {
		end := ends[n]
		k := end
		if k < len(s) && s[k] == '-' {
			k++
		}
		rest := strings.ToLower(s[k:])
		for _, suffix := range versionSuffixes {
			if strings.HasPrefix(rest, suffix) {
				m := k + len(suffix)
				for m < len(s) && isDigit(s[m]) {
					m++
				}
				if clear(m) {
					return m
				}
			}
		}
		if k < len(s) && isLetter(s[k]) {
			m := k + 1
			for m < len(s) && isDigit(s[m]) {
				m++
			}
			if clear(m) {
				return m
			}
		}
		if clear(end) {
			return end
		}
	}
	return -1
}

func tokenize(s string) []token {
	var toks []token
	for i := 0; i < len(s); {
		c := s[i]
		if end := matchVersion(s, i); end > 0 {
			toks = append(toks, token{"ver", s[i:end]})
			i = end
			continue
		}
		switch {
		case c == '<':
			if i+1 < len(s) && s[i+1] == '=' {
				toks = append(toks, token{"op", "<="})
				i += 2
			} else {
				toks = append(toks, token{"op", "<"})
				i++
			}
		case c == '/':
			toks = append(toks, token{"sep", "/"})
			i++
		case isLetter(c) || c == '_':
			j := i + 1
			for j < len(s) && (isWord(s[j]) || s[j] == '+' || s[j] == '#') {
				j++
			}
			toks = append(toks, token{"word", s[i:j]})
			i = j
		default:
			i++
		}
	}
	return toks
}

// dashRange rewrites "4.87 - 4.91" as "4.87 <= 4.91" so it reads as a range, not a title separator.
func dashRange(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		end := matchVersion(s, i)
		if end < 0 {
			out.WriteByte(s[i])
			i++
			continue
		}
		j := end
		for j < len(s) && isSpace(s[j]) {
			j++
		}
		if j > end && j < len(s) && s[j] == '-' {
			k := j + 1
			for k < len(s) && isSpace(s[k]) {
				k++
			}
			if k > j+1 {
				if end2 := matchVersion(s, k); end2 > 0 {
					out.WriteString(s[i:end] + " <= " + s[k:end2])
					i = end2
					continue
				}
			}
		}
		out.WriteString(s[i:end])
		i = end
	}
	return out.String()
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

// Words allowed between the product name and its version in a title.
var filler = map[string]bool{"http": true, "https": true, "httpd": true, "server": true, "daemon": true,
	"version": true, "v": true, "for": true, "on": true, "and": true, "or": true, "core": true, "win32": true,
	"windows": true, "linux": true, "unix": true, "x86": true, "x64": true, "prior": true, "to": true,
	"before": true, "through": true}

func isWild(version string) bool { return wildRe.MatchString(version) }

func wildPrefix(version string) string {
	if loc := wildRe.FindStringIndex(version); loc != nil {
		return version[:loc[0]]
	}
	return version
}

func trimV(version string) string { return strings.TrimLeft(version, "vV") }

func exactMatch(query, version string) bool {
	version = trimV(version)
	if isWild(version) {
		return isPrefix(wildPrefix(version), query)
	}
	return sameVersion(query, version)
}

// below handles "q < 1.3.37/2.0.59/2.2.3": compare against the bound on the same branch.
// It returns 0 (not covered), 1 (covered only by a bound on another major version, such as
// 1.3.20 against "<= 2.4.48") or 2 (covered on its own branch).
func below(query string, uppers []string, inclusive bool) int {
	trimmed := make([]string, len(uppers))
	for i, u := range uppers {
		trimmed[i] = trimV(u)
	}
	qp := parts(query)
	var branch []string
	for _, u := range trimmed {
		if eqParts(firstN(parts(u), 2), firstN(qp, 2)) {
			branch = append(branch, u)
		}
	}
	if len(branch) == 0 {
		if len(trimmed) > 1 {
			lowest := trimmed[0]
			for _, u := range trimmed[1:] {
				if vcmp(wildPrefix(u), wildPrefix(lowest)) < 0 {
					lowest = u
				}
			}
			branch = []string{lowest}
		} else {
			branch = trimmed
		}
	}
	best := 0
	for _, u := range branch {
		ok := false
		if isWild(u) {
			head := parts(wildPrefix(u))
			ok = cmpParts(head, firstN(qp, len(head))) > 0 || isPrefix(wildPrefix(u), query)
		} else if inclusive {
			ok = vcmp(query, u) <= 0
		} else {
			ok = vcmp(query, u) < 0
		}
		if ok {
			score := 1
			if sameMajor(u, query) {
				score = 2
			}
			if score > best {
				best = score
			}
		}
	}
	return best
}

type constraint struct {
	exact      bool
	start, end int
	version    string   // exact
	low        string   // range lower bound ("" = open)
	uppers     []string // range upper bounds, one per branch
	inclusive  bool
}

// constraints turns title tokens into exact versions and ranges.
func constraints(toks []token) []constraint {
	var found []constraint
	for i := 0; i < len(toks); {
		t := toks[i]
		if t.kind == "op" {
			low, start := "", i
			if i > 0 && toks[i-1].kind == "ver" {
				low, start = trimV(toks[i-1].text), i-1
				if n := len(found); n > 0 && found[n-1].exact && found[n-1].start == i-1 {
					found = found[:n-1] // that version was a lower bound, not an exact hit
				}
			}
			var uppers []string
			j := i + 1
			for j < len(toks) && (toks[j].kind == "ver" || toks[j].kind == "sep") {
				if toks[j].kind == "ver" {
					if len(uppers) > 0 && j+1 < len(toks) && toks[j+1].kind == "op" {
						break // lower bound of the next range: "0.7.0 < 0.7.61 / 0.6.0 < 0.6.38"
					}
					uppers = append(uppers, toks[j].text)
				}
				j++
			}
			if len(uppers) > 0 {
				n := len(found)
				if low == "" && n > 0 && !found[n-1].exact && found[n-1].low == "" && found[n-1].end == start {
					found[n-1].uppers = append(found[n-1].uppers, uppers...) // "< 7.58 / < 8.3.9" is one per-branch list
					found[n-1].end = j
				} else {
					found = append(found, constraint{start: start, end: j, low: low, uppers: uppers, inclusive: t.text == "<="})
				}
			}
			i = j
			continue
		}
		if t.kind == "ver" {
			found = append(found, constraint{exact: true, start: i, end: i + 1, version: t.text})
		}
		i++
	}
	return found
}

func covers(c constraint, query string) int {
	if c.exact {
		if exactMatch(query, c.version) {
			return 2
		}
		return 0
	}
	if c.low != "" && vcmp(query, wildPrefix(c.low)) < 0 {
		return 0
	}
	hit := below(query, c.uppers, c.inclusive)
	if hit > 0 && c.low != "" {
		return 2
	}
	return hit
}

// titleMatch: does this exploit title cover version `query` of the product named by `terms`?
//
//	 2  a version/range right after the product name covers the query
//	 1  covered only by an open-ended bound on another major version
//	 0  the title names versions, but not this one (or for another product)
//	-1  the title carries no version information
func titleMatch(title, query string, terms []string) int {
	head := strings.SplitN(dashRange(title), " - ", 2)[0]
	toks := tokenize(head)
	names := map[string]bool{}
	for _, t := range terms {
		t = strings.ToLower(t)
		names[t] = true
		for _, p := range nameSplitRe.Split(t, -1) {
			if p != "" {
				names[p] = true
			}
		}
	}
	cs := constraints(toks)
	if len(cs) == 0 {
		return -1
	}
	best := 0
	for _, c := range cs {
		j := c.start - 1
		for j >= 0 && (toks[j].kind != "word" || filler[strings.ToLower(toks[j].text)]) {
			j--
		}
		if j >= 0 && names[strings.ToLower(toks[j].text)] {
			if score := covers(c, query); score > best {
				best = score
			}
		}
	}
	return best
}
