package main

import (
	"reflect"
	"testing"
)

func TestOrder(t *testing.T) {
	less := [][2]string{{"2.2.1", "2.2.1a"}, {"2.2.1a", "2.2.2"}, {"0.9.6b", "0.9.6d"}, {"1.3.9", "1.3.20"},
		{"1.0rc1", "1.0"}, {"9.0.0.M1", "9.0.0"}, {"7.2", "7.2p1"}, {"7.2p2", "7.2p10"}, {"1.9", "1.10"},
		{"1.99999999999999999999", "1.100000000000000000000"}}
	for _, c := range less {
		if vcmp(c[0], c[1]) >= 0 {
			t.Errorf("%s should sort below %s", c[0], c[1])
		}
	}
	if vcmp("1.3", "1.3.0") != 0 {
		t.Error("1.3 should equal 1.3.0")
	}
}

func TestSameAndRange(t *testing.T) {
	if !sameVersion("2.2", "2.2.8") || sameVersion("2.2.1a", "2.2.8") {
		t.Error("sameVersion prefix handling")
	}
	if !inRange("2.8.4", "", "", "", "2.8.7") || inRange("2.8.7", "", "", "", "2.8.7") {
		t.Error("exclusive upper bound")
	}
	if !inRange("2.2.1a", "2.2.0", "", "2.2.8", "") {
		t.Error("inclusive range")
	}
}

func TestTitles(t *testing.T) {
	nginx := "nginx 0.7.0 < 0.7.61 / 0.6.0 < 0.6.38 / 0.5.0 < 0.5.37 - PoC"
	drupal := "Drupal < 7.58 / < 8.3.9 / < 8.4.6 / < 8.5.1 - 'Drupalgeddon2'"
	openfuck := "Apache mod_ssl < 2.8.7 OpenSSL - 'OpenFuckV2.c' Remote Buffer Overflow (2)"
	cases := []struct {
		title, query, term string
		want               int
	}{
		{openfuck, "2.8.4", "mod_ssl", 2},
		{openfuck, "1.3.20", "apache", 0},
		{"Samba < 2.2.8 (Linux/BSD) - Remote Code Execution", "2.2.1a", "samba", 2},
		{"Samba 2.2.0 < 2.2.8 (OSX) - trans2open Overflow (Metasploit)", "2.2.1a", "samba", 2},
		{"Samba 2.2.x - 'nttrans' Remote Buffer Overflow", "2.2.1a", "samba", 2},
		{"Samba 2.2.8 - 'SMBtrans2' Brute Force", "2.2.1a", "samba", 0},
		{"Samba 3.0.20 < 3.0.25rc3 - 'Username' map script", "2.2.1a", "samba", 0},
		{"Samba 3.0.20 < 3.0.25rc3 - 'Username' map script", "3.0.20", "samba", 2},
		{"Samba 3.0.20 < 3.0.25rc3 - 'Username' map script", "3.0.25", "samba", 0},
		{"Apache 1.3.x < 2.0.48 mod_userdir - Remote Users Disclosure", "1.3.20", "apache", 2},
		{"Apache < 1.3.37/2.0.59/2.2.3 mod_rewrite - Remote Overflow", "1.3.20", "apache", 2},
		{"Apache < 1.3.37/2.0.59/2.2.3 mod_rewrite - Remote Overflow", "2.2.4", "apache", 0},
		{"Apache Tomcat < 5.5.17 - Remote Directory Listing", "1.3.20", "apache", 0},
		{"Apache HTTP Server 2.4.49 - Path Traversal", "2.4.49", "apache", 2},
		{"Apache - Remote Memory Exhaustion (Denial of Service)", "1.3.20", "apache", -1},
		{"ProFTPd 1.3.5 - 'mod_copy' Command Execution", "1.3.5a", "proftpd", 0},
		{"OpenSSH 7.2 - x", "7.2p1", "openssh", 2},
		{"WordPress Core 4.7.0/4.7.1 - Content Injection", "4.7.1", "wordpress", 2},
		{"WordPress Plugin Foo 1.2 - SQLi", "1.2", "wordpress", 0},
		{nginx, "0.6.10", "nginx", 2},
		{nginx, "0.6.40", "nginx", 0},
		{"Exim 4.87 - 4.91 - Local Privilege Escalation", "4.89", "exim", 2},
		{"Exim 4.87 - 4.91 - Local Privilege Escalation", "4.92", "exim", 0},
		{drupal, "8.4.0", "drupal", 2},
		{drupal, "8.4.6", "drupal", 0},
		{"Drupal < 8.3.9 / < 8.4.6 - x", "7.50", "drupal", 1},
		{"Webmin 1.920 - Unauthenticated RCE", "1.92", "webmin", 0},
	}
	for _, c := range cases {
		if got := titleMatch(c.title, c.query, []string{c.term}); got != c.want {
			t.Errorf("titleMatch(%q, %q) = %d, want %d", c.title, c.query, got, c.want)
		}
	}
}

func TestParseQuery(t *testing.T) {
	cases := []struct {
		in   string
		want []segment
	}{
		{"mod_ssl 2.8.4", []segment{{[]string{"mod_ssl"}, "2.8.4"}}},
		{"Apache/1.3.20 (Unix) mod_ssl/2.8.4 OpenSSL/0.9.6b", []segment{{[]string{"apache"}, "1.3.20"}, {[]string{"mod_ssl"}, "2.8.4"}, {[]string{"openssl"}, "0.9.6b"}}},
		{"samba-2.2.1a", []segment{{[]string{"samba"}, "2.2.1a"}}},
		{"log4j", []segment{{[]string{"log4j"}, ""}}},
		{"openssh_7.2p1", []segment{{[]string{"openssh"}, "7.2p1"}}},
		{"OpenSSH 7.2p1 Ubuntu 4ubuntu2.8", []segment{{[]string{"openssh"}, "7.2p1"}}},
		{"Apache httpd 2.4.49 ((Unix))", []segment{{[]string{"apache", "httpd"}, "2.4.49"}}},
		{"php 8.1.0-dev", []segment{{[]string{"php"}, "8.1.0-dev"}}},
		{"mod_ssl 2.8.4.", []segment{{[]string{"mod_ssl"}, "2.8.4"}}},
		{"apache* 2.4.49", []segment{{[]string{"apache"}, "2.4.49"}}},
		{"Samba smbd 3.X - 4.X", []segment{{[]string{"samba", "smbd"}, "3"}}},
		{"   ", nil},
	}
	for _, c := range cases {
		if got := parseQuery([]string{c.in}); !reflect.DeepEqual(got, c.want) {
			t.Errorf("parseQuery(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestArgs(t *testing.T) {
	o, err := parseArgs([]string{"-q", "samba", "-n5", "--pocs=2", "2.2.1a", "-n", "-1", "-o", "/tmp/x", "--", "-weird"})
	if err != nil || o.limit != -1 || o.pocs != 2 || !o.quiet || o.out != "/tmp/x" ||
		!reflect.DeepEqual(o.query, []string{"samba", "2.2.1a", "-weird"}) {
		t.Errorf("parseArgs: %+v %v", o, err)
	}
	for _, bad := range [][]string{{"--bogus"}, {"-n"}, {"-n", "abc"}} {
		if _, err := parseArgs(bad); err == nil {
			t.Errorf("parseArgs(%v) should fail", bad)
		}
	}
}

func TestWrap(t *testing.T) {
	got := wrap("allows remote attackers to use a client-side buffer overflow", 30, "  ", 0, "")
	want := []string{"  allows remote attackers to", "  use a client-side buffer", "  overflow"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("wrap = %q", got)
	}
	if s := shorten("one two three four five", 14, " …"); s != "one two …" {
		t.Errorf("shorten = %q", s)
	}
}

func TestTrustOrder(t *testing.T) {
	edbVerified := &exploit{ID: 1, Source: "exploitdb", Verified: 1}
	msf := &exploit{ID: 2, Source: "metasploit", Verified: 1}
	edb := &exploit{ID: 3, Source: "exploitdb"}
	nuclei := &exploit{ID: 4, Source: "nuclei", Verified: 1}
	github := &exploit{ID: 5, Source: "github", Stars: 9000}
	g := newGroup("CVE-0000-0000")
	for _, e := range []*exploit{github, nuclei, edb, msf, edbVerified} {
		g.Exploits[e.ID] = e
	}
	g.Matched[github.ID] = true // a version match never lifts a less trusted source above a more trusted one
	var got []int64
	for _, e := range sortedExploits(g) {
		got = append(got, e.ID)
	}
	if !reflect.DeepEqual(got, []int64{1, 2, 3, 4, 5}) {
		t.Errorf("exploit order = %v, want Exploit-DB verified, Metasploit, Exploit-DB, Nuclei, GitHub", got)
	}

	tiers := []struct {
		g    group
		want int
	}{
		{group{NVD: 3, Title: 3, TitleTrust: 5}, tierConfirmed},
		{group{NVD: 3, Title: 3, TitleTrust: 1}, tierNVDOnly}, // a GitHub mention does not confirm anything
		{group{NVD: 3}, tierNVDOnly},
		{group{Title: 3, TitleTrust: 5}, tierTitleVerified},
		{group{Title: 3, TitleTrust: 4}, tierTitleOnly},
		{group{NVD: 2}, tierOpenRange},
		{group{NVD: 1}, tierAllVersions},
	}
	for _, c := range tiers {
		if got := c.g.tier(); got != c.want {
			t.Errorf("tier(%+v) = %d, want %d", c.g, got, c.want)
		}
	}
}
