package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/term"
)

func itoa(n int) string { return strconv.Itoa(n) }

type painter struct{ on bool }

var colorCodes = map[string]string{"red": "31", "green": "32", "yellow": "33", "blue": "34", "magenta": "35",
	"cyan": "36", "grey": "90", "bold": "1"}

func (p painter) paint(text string, styles ...string) string {
	if !p.on || len(styles) == 0 {
		return text
	}
	codes := make([]string, len(styles))
	for i, s := range styles {
		codes[i] = colorCodes[s]
	}
	return "\033[" + strings.Join(codes, ";") + "m" + text + "\033[0m"
}

func severityStyle(sev string) []string {
	switch sev {
	case "CRITICAL":
		return []string{"red", "bold"}
	case "HIGH":
		return []string{"red"}
	case "MEDIUM":
		return []string{"yellow"}
	case "LOW":
		return []string{"green"}
	}
	return []string{"grey"}
}

func isTTY(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

// termSize honours COLUMNS/LINES, then asks the terminal, then falls back.
func termSize(fallbackCols, fallbackRows int) (cols, rows int) {
	cols, _ = strconv.Atoi(os.Getenv("COLUMNS"))
	rows, _ = strconv.Atoi(os.Getenv("LINES"))
	if cols <= 0 || rows <= 0 {
		if w, h, err := term.GetSize(int(os.Stdout.Fd())); err == nil {
			if cols <= 0 {
				cols = w
			}
			if rows <= 0 {
				rows = h
			}
		}
	}
	if cols <= 0 {
		cols = fallbackCols
	}
	if rows <= 0 {
		rows = fallbackRows
	}
	return cols, rows
}

func collapse(s string) string { return strings.Join(strings.Fields(s), " ") }

func runeLen(s string) int { return len([]rune(s)) }

// --------------------------------------------------------------------------- word wrap

func isWordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' }

// wrapChunks splits text into words and single spaces; a word may also break after a hyphen
// that joins two letter-ending pieces ("client-side" -> "client-", "side").
func wrapChunks(text string) []string {
	var chunks []string
	for i, w := range strings.Fields(text) {
		if i > 0 {
			chunks = append(chunks, " ")
		}
		r := []rune(w)
		start := 0
		for k := 2; k < len(r)-1; k++ {
			if r[k] != '-' || !isWordRune(r[k-1]) || unicode.IsDigit(r[k-1]) || !isWordRune(r[k-2]) || k-2 < start {
				continue
			}
			ok := false
			for m := k + 1; m < len(r) && isWordRune(r[m]); m++ {
				if m > k+1 && !unicode.IsDigit(r[m]) {
					ok = true
					break
				}
			}
			if ok {
				chunks = append(chunks, string(r[start:k+1]))
				start = k + 1
			}
		}
		chunks = append(chunks, string(r[start:]))
	}
	return chunks
}

// wrap lays chunks out in lines of at most width (indent included). With maxLines > 0 the text
// is cut there and the placeholder appended.
func wrap(text string, width int, indent string, maxLines int, placeholder string) []string {
	chunks := wrapChunks(text)
	var lines []string
	room := width - runeLen(indent)
	for len(chunks) > 0 {
		var cur []string
		curLen := 0
		if chunks[0] == " " && len(lines) > 0 {
			chunks = chunks[1:]
		}
		for len(chunks) > 0 {
			l := runeLen(chunks[0])
			if curLen+l > room {
				break
			}
			cur = append(cur, chunks[0])
			curLen += l
			chunks = chunks[1:]
		}
		if len(chunks) > 0 && runeLen(chunks[0]) > room { // a single word longer than the line
			space := room - curLen
			if space < 1 && len(cur) == 0 {
				space = 1
			}
			if space >= 1 {
				r := []rune(chunks[0])
				cur = append(cur, string(r[:space]))
				curLen += space
				chunks[0] = string(r[space:])
			}
		}
		if len(cur) > 0 && cur[len(cur)-1] == " " {
			curLen--
			cur = cur[:len(cur)-1]
		}
		if len(cur) == 0 {
			continue
		}
		last := len(chunks) == 0 || (len(chunks) == 1 && chunks[0] == " ")
		if maxLines == 0 || len(lines)+1 < maxLines || (last && curLen <= room) {
			lines = append(lines, indent+strings.Join(cur, ""))
			continue
		}
		for len(cur) > 0 {
			if cur[len(cur)-1] != " " && curLen+runeLen(placeholder) <= room {
				lines = append(lines, indent+strings.Join(cur, "")+placeholder)
				return lines
			}
			curLen -= runeLen(cur[len(cur)-1])
			cur = cur[:len(cur)-1]
		}
		lines = append(lines, indent+strings.TrimLeft(placeholder, " "))
		return lines
	}
	return lines
}

func shorten(text string, width int, placeholder string) string {
	return strings.Join(wrap(text, width, "", 1, placeholder), "")
}

// --------------------------------------------------------------------------- result lines

var confidence = map[int]string{6: "confirmed by NVD and exploit title", 5: "NVD version data only",
	4: "exploit title only", 3: "exploit title only", 2: "open-ended range", 1: "all-versions entry", 0: "unknown",
	-1: "direct lookup"}

var tierTag = map[int]struct {
	text  string
	style []string
}{
	6: {"CONFIRMED", []string{"green", "bold"}}, 5: {"(NVD only)", []string{"grey"}},
	4: {"(title match only)", []string{"grey"}}, 3: {"(title match only)", []string{"grey"}},
	2: {"(open-ended range)", []string{"grey"}}, 1: {"(all-versions entry)", []string{"grey"}},
}

var trustName = map[int]string{5: "exploit-db verified", 4: "metasploit", 3: "exploit-db unverified", 2: "nuclei", 1: "github poc"}

func refOf(e *exploit) string {
	switch e.Source {
	case "exploitdb":
		return "EDB-" + e.ExtID
	case "nuclei":
		return "nuclei:" + e.ExtID
	}
	return e.ExtID
}

func printExploit(e *exploit, p painter, width int, star bool) {
	var tag, meta, colour string
	switch e.Source {
	case "exploitdb":
		tag, meta, colour = "EDB-"+e.ExtID, e.Type+"/"+e.Platform, "green"
	case "metasploit":
		tag, meta, colour = "MSF", e.ExtID, "magenta"
	case "nuclei":
		tag, meta, colour = "NUCLEI", "nuclei:"+e.ExtID, "cyan"
	default:
		tag, meta, colour = "GITHUB", "★ "+itoa(e.Stars), "blue"
	}
	mark := " "
	if star {
		mark = p.paint("●", "green")
	}
	check := ""
	if e.Source == "exploitdb" && e.Verified != 0 {
		check = p.paint(" ✔", "green")
	}
	title := collapse(e.Title)
	room := width - 20
	if room < 20 {
		room = 20
	}
	if r := []rune(title); len(r) > room {
		title = string(r[:room-1]) + "…"
	}
	fmt.Printf("  %s %s %s%s\n", mark, p.paint(pad(tag, 10), colour, "bold"), title, check)
	fmt.Printf("    %s %s\n", strings.Repeat(" ", 10), p.paint(meta+"  ·  "+e.URL, "grey"))
}

func printGroup(g *group, p painter, width, pocs int, versioned bool) {
	head := []string{p.paint(g.CVE, "bold")}
	if g.CVSS != nil {
		label := g.Severity
		if label == "" {
			label = "CVSS"
		}
		head = append(head, p.paint(fmt.Sprintf("%s %.1f", label, *g.CVSS), severityStyle(g.Severity)...))
	}
	if g.Published != "" {
		head = append(head, p.paint(g.Published, "grey"))
	}
	if g.Product != "" {
		head = append(head, p.paint(g.Product, "cyan"))
	}
	if g.KEV != "" {
		text := "KNOWN EXPLOITED"
		if g.Ransomware {
			text += " · RANSOMWARE"
		}
		head = append(head, p.paint(text, "red", "bold"))
	}
	if tag, ok := tierTag[g.tier()]; ok && versioned {
		head = append(head, p.paint(tag.text, tag.style...))
	}
	fmt.Println("\n" + p.paint("▌ ", "red") + strings.Join(head, "  "))
	if g.Description != "" {
		short := shorten(collapse(g.Description), 300, " …")
		fmt.Println(strings.Join(wrap(short, width-4, "  ", 0, ""), "\n"))
	}
	shown, hidden := 0, 0
	for _, e := range sortedExploits(g) {
		if e.Source == "github" {
			if pocs > 0 && shown >= pocs {
				hidden++
				continue
			}
			shown++
		}
		printExploit(e, p, width, g.Matched[e.ID])
	}
	if hidden > 0 {
		fmt.Println(p.paint(fmt.Sprintf("    … %d more GitHub PoCs (use -x 0 to list them all)", hidden), "grey"))
	}
	if len(g.Exploits) == 0 {
		fmt.Println(p.paint("    no public exploit indexed", "grey"))
	}
}
