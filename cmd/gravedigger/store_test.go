package main

import (
	"archive/tar"
	"compress/gzip"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestInsideRefusesEscape(t *testing.T) {
	base := t.TempDir()
	for _, rel := range []string{"../../etc/passwd", "/etc/passwd", "a/../../b"} {
		if got := inside(base, rel); got != "" {
			t.Errorf("inside(%q) = %q, want refusal", rel, got)
		}
	}
	if inside(base, "a/b.c") == "" {
		t.Error("a path inside the folder should be allowed")
	}
}

func TestExtractIsInert(t *testing.T) {
	tmp := t.TempDir()
	tarball := filepath.Join(tmp, "repo.tar.gz")
	fh, _ := os.Create(tarball)
	gz := gzip.NewWriter(fh)
	tw := tar.NewWriter(gz)
	add := func(name string, kind byte, link, data string) {
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: kind, Linkname: link, Mode: 0o755, Size: int64(len(data))})
		tw.Write([]byte(data))
	}
	add("repo-main/poc.py", tar.TypeReg, "", "print(1)")
	add("repo-main/../../escaped.txt", tar.TypeReg, "", "x")
	add("repo-main/link", tar.TypeSymlink, "/etc/passwd", "")
	tw.Close()
	gz.Close()
	fh.Close()

	dest := filepath.Join(tmp, "out")
	n, truncated, err := extract(tarball, dest)
	if err != nil || n != 1 || truncated {
		t.Fatalf("extract = %d, %v, %v", n, truncated, err)
	}
	entries, _ := os.ReadDir(dest)
	if len(entries) != 1 || entries[0].Name() != "poc.py" {
		t.Errorf("unexpected files: %v", entries)
	}
	if info, _ := os.Stat(filepath.Join(dest, "poc.py")); runtime.GOOS != "windows" && info.Mode()&0o111 != 0 {
		t.Error("extracted file must not be executable")
	}
	if _, err := os.Stat(filepath.Join(tmp, "escaped.txt")); err == nil {
		t.Error("a file escaped the destination folder")
	}
}

const sampleCSV = "id,file,description,date_published,author,type,platform,port,date_added,date_updated,verified,codes\n" +
	"764,exploits/unix/remote/764.c,\"Apache mod_ssl < 2.8.7 OpenSSL - 'OpenFuckV2.c' Remote Buffer Overflow (1)\",2003-04-04,spabam,remote,unix,80,,,1,CVE-2002-0082;OSVDB-857\n" +
	"10,exploits/multiple/remote/10.c,\"Samba < 2.2.8 (Linux/BSD) - Remote Code Execution\",2003-04-10,eSDee,remote,multiple,139,,,1,OSVDB-4469;CVE-2003-0201\n"

func TestBadDownloadKeepsData(t *testing.T) {
	t.Setenv("GRAVEDIGGER_HOME", t.TempDir())
	db, err := openDB()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	file := filepath.Join(t.TempDir(), "edb.csv")
	load := func(content string) error {
		os.WriteFile(file, []byte(content), 0o644)
		return inTx(db, func(tx *sql.Tx) error {
			_, err := loadExploitDB(tx, file)
			return err
		})
	}
	if err := load(sampleCSV); err != nil {
		t.Fatal(err)
	}
	for name, junk := range map[string]string{
		"error page":     "<html>503 maintenance</html>",
		"header only":    "id,file,description\n",
		"truncated file": sampleCSV[:len(sampleCSV)/2+60] + "\n",
	} {
		if err := load(junk); err == nil && name != "truncated file" {
			t.Errorf("%s: load should have been refused", name)
		}
		if n := count(db, "SELECT COUNT(*) FROM exploit"); n < 1 {
			t.Errorf("%s: index was wiped (%d rows left)", name, n)
		}
	}
	if n := count(db, "SELECT COUNT(*) FROM exploit_cve WHERE cve='CVE-2002-0082'"); n != 1 {
		t.Errorf("CVE link lost: %d", n)
	}
	if e := resolve(db, "edb-764"); e == nil || e.Path != "exploits/unix/remote/764.c" {
		t.Errorf("resolve: %+v", e)
	}
	if resolve(db, "../../etc/passwd") != nil {
		t.Error("resolve must only return indexed exploits")
	}
}
