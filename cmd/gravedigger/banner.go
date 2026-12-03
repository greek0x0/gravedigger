package main

import (
	"fmt"
	"strings"
)

const version = "0.3.0"

// ASCII banner, assembled from a glyph table so the columns always line up.
var glyphs = map[rune][6]string{
	'G': {" ██████╗ ", "██╔════╝ ", "██║  ███╗", "██║   ██║", "╚██████╔╝", " ╚═════╝ "},
	'R': {"██████╗ ", "██╔══██╗", "██████╔╝", "██╔══██╗", "██║  ██║", "╚═╝  ╚═╝"},
	'A': {" █████╗ ", "██╔══██╗", "███████║", "██╔══██║", "██║  ██║", "╚═╝  ╚═╝"},
	'V': {"██╗   ██╗", "██║   ██║", "██║   ██║", "╚██╗ ██╔╝", " ╚████╔╝ ", "  ╚═══╝  "},
	'E': {"███████╗", "██╔════╝", "█████╗  ", "██╔══╝  ", "███████╗", "╚══════╝"},
	'D': {"██████╗ ", "██╔══██╗", "██║  ██║", "██║  ██║", "██████╔╝", "╚═════╝ "},
	'I': {"██╗", "██║", "██║", "██║", "██║", "╚═╝"},
}

// An original 8-bit style gravedigger knight: plumed helm, shovel held blade-up.
var knight = []string{
	"  ▄▄▄              ",
	" █████     ▄▟▀     ",
	" ▀███▀    ▄██▄     ",
	"   █     ██████    ",
	"   █     █▄▀▀▄█    ",
	"   █     ▀████▀    ",
	"   █▄▄▟██████████▙ ",
	"   █▀▀▜██████████▛ ",
	"   █     ██████    ",
	"   █     ██▀▀██    ",
	"   █    ▄██  ██▄   ",
	"▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒▒",
}

func word(text string) []string {
	rows := make([]string, 6)
	for _, ch := range text {
		for r := 0; r < 6; r++ {
			rows[r] += glyphs[ch][r]
		}
	}
	return rows
}

func pad(s string, width int) string {
	if n := len([]rune(s)); n < width {
		return s + strings.Repeat(" ", width-n)
	}
	return s
}

// renderBanner uses a retro palette: sky-blue lettering over deep blue, gold accents, green turf.
func renderBanner(color bool) string {
	sky, deep, gold, green, grey, bold, off := "\033[96m", "\033[34m", "\033[93m", "\033[32m", "\033[90m", "\033[1m", "\033[0m"
	if !color {
		sky, deep, gold, green, grey, bold, off = "", "", "", "", "", "", ""
	}
	type row struct{ tint, text string }
	var rows []row
	for _, r := range word("GRAVE") {
		rows = append(rows, row{sky, r})
	}
	for _, r := range word("DIGGER") {
		rows = append(rows, row{deep, r})
	}
	lines := []string{""}
	for i, r := range rows {
		art := sky
		if i == len(knight)-1 {
			art = green
		} else if i < 3 {
			art = gold
		}
		lines = append(lines, "  "+bold+r.tint+pad(r.text, 51)+off+art+knight[i]+off)
	}
	lines = append(lines, "",
		fmt.Sprintf("  %s%s▶ GRAVEDIGGER v%s%s  %sgrab a spade :: dig up the exploit behind every CVE%s", bold, gold, version, off, sky, off),
		fmt.Sprintf("  %sExploit-DB · PoC-in-GitHub · Metasploit · Nuclei · NVD · CISA KEV — offline, no API keys%s", grey, off),
		"")
	return strings.Join(lines, "\n")
}
