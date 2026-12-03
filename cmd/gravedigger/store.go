package main

import (
	"archive/tar"
	"compress/gzip"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The exploits folder: fetch an indexed exploit on demand, keep it on disk, read it back.
//
// Only things already in the local index can be fetched, and nothing fetched is ever
// executed or made executable - files are written as plain data to be read.

var rawBase = map[string]string{
	"exploitdb":  "https://gitlab.com/exploit-database/exploitdb/-/raw/main/",
	"metasploit": "https://raw.githubusercontent.com/rapid7/metasploit-framework/master",
	"nuclei":     "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/",
}

const (
	githubTarball = "https://codeload.github.com/%s/tar.gz/HEAD"
	maxFiles      = 5000
	maxBytes      = 200 * 1024 * 1024
)

var refPatterns = []struct {
	re     *regexp.Regexp
	source string
}{
	{regexp.MustCompile(`(?i)^(?:edb[-:]?)?(\d+)$`), "exploitdb"},
	{regexp.MustCompile(`(?i)^nuclei:(CVE-\d{4}-\d{4,})$`), "nuclei"},
	{regexp.MustCompile(`(?i)^(?:msf:)?((?:exploit|auxiliary)/[\w./-]+)$`), "metasploit"},
	{regexp.MustCompile(`^(?:github:)?([\w.-]+/[\w.-]+)$`), "github"},
}

var unsafeRe = regexp.MustCompile(`[^\w.-]`)

func absPath(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[1:])
		}
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

func exploitsDir(db *sql.DB, override string) string {
	path := override
	if path == "" {
		path = os.Getenv("GRAVEDIGGER_EXPLOITS")
	}
	if path == "" {
		path = getMeta(db, "exploits_dir", "")
	}
	if path == "" {
		path = filepath.Join(homeDir(), "exploits")
	}
	path = absPath(path)
	os.MkdirAll(path, 0o755)
	return path
}

func setExploitsDir(db *sql.DB, path string) error {
	path = absPath(path)
	if err := os.MkdirAll(path, 0o755); err != nil {
		return err
	}
	return setMeta(db, "exploits_dir", path)
}

// resolve maps what the user typed (EDB-764, exploit/linux/samba/trans2open, nuclei:CVE-..., owner/repo)
// to an exploit in the index.
func resolve(db *sql.DB, ref string) *exploit {
	ref = strings.TrimSpace(ref)
	for _, p := range refPatterns {
		m := p.re.FindStringSubmatch(ref)
		if m == nil {
			continue
		}
		e := &exploit{}
		err := db.QueryRow(`SELECT `+exploitCols+` FROM exploit e WHERE e.source=? AND e.ext_id=? COLLATE NOCASE LIMIT 1`,
			p.source, m[1]).Scan(e.dest()...)
		if err == nil {
			return e
		}
	}
	return nil
}

func safeName(name string) string {
	name = strings.Trim(unsafeRe.ReplaceAllString(name, "_"), ".")
	if name == "" {
		return "file"
	}
	return name
}

func localPath(e *exploit, base string) string {
	switch e.Source {
	case "exploitdb":
		return filepath.Join(base, "exploitdb", safeName(filepath.Base(filepath.FromSlash(e.Path))))
	case "metasploit":
		return filepath.Join(base, "metasploit", safeName(e.ExtID)+".rb")
	case "nuclei":
		return filepath.Join(base, "nuclei", safeName(e.ExtID)+".yaml")
	}
	return filepath.Join(base, "github", safeName(strings.ReplaceAll(e.ExtID, "/", "__")))
}

// inside resolves rel under base, refusing anything that escapes it.
func inside(base, rel string) string {
	root, err := filepath.EvalSymlinks(base)
	if err != nil {
		root = filepath.Clean(base)
	}
	if filepath.IsAbs(rel) || filepath.VolumeName(rel) != "" {
		return ""
	}
	target := filepath.Join(root, filepath.FromSlash(rel))
	if real, err := filepath.EvalSymlinks(target); err == nil {
		target = real
	}
	if target == root || strings.HasPrefix(target, root+string(os.PathSeparator)) {
		return target
	}
	return ""
}

// extract unpacks a repo tarball as inert files: no links, no devices, no paths outside dest, no exec bits.
func extract(tarball, dest string) (count int, truncated bool, err error) {
	fh, err := os.Open(tarball)
	if err != nil {
		return 0, false, err
	}
	defer fh.Close()
	gz, err := gzip.NewReader(fh)
	if err != nil {
		return 0, false, err
	}
	root := filepath.Clean(dest)
	var total int64
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return count, false, nil
		}
		if err != nil {
			return count, false, err
		}
		slash := strings.IndexByte(hdr.Name, '/')
		if slash < 0 || hdr.Typeflag != tar.TypeReg {
			continue
		}
		rel := hdr.Name[slash+1:]
		if rel == "" || filepath.IsAbs(rel) {
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(rel))
		if !strings.HasPrefix(target, root+string(os.PathSeparator)) {
			continue
		}
		count++
		total += hdr.Size
		if count > maxFiles || total > maxBytes {
			return count - 1, true, nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return count, false, err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return count, false, err
		}
		_, err = io.Copy(out, tr)
		out.Close()
		if err != nil {
			return count, false, err
		}
	}
}

// fetchExploit makes sure the exploit is in the folder. path is "" if the source no longer has it.
func fetchExploit(e *exploit, base string, force bool) (path, note string, err error) {
	path = localPath(e, base)
	if _, serr := os.Stat(path); serr == nil && !force {
		return path, "already saved", nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", "", err
	}
	if e.Source == "github" {
		tarball := path + ".tar.gz"
		status, _, err := download(fmt.Sprintf(githubTarball, e.ExtID), tarball, "")
		if err != nil {
			return "", "", err
		}
		if status != "ok" {
			return "", "repository is gone or private", nil
		}
		defer os.Remove(tarball)
		n, truncated, err := extract(tarball, path)
		if err != nil {
			return "", "", err
		}
		note = fmt.Sprintf("%d files", n)
		if truncated {
			note += " (stopped at the size limit)"
		}
		return path, note, nil
	}
	status, _, err := download(rawBase[e.Source]+e.Path, path, "")
	if err != nil {
		return "", "", err
	}
	if status != "ok" {
		return "", "file is no longer published at the source", nil
	}
	return path, "downloaded", nil
}

// repoFiles lists a folder's files first, then each sub-folder in name order.
func repoFiles(root string) []string {
	var out []string
	var walk func(dir, rel string)
	walk = func(dir, rel string) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			if !e.IsDir() {
				out = append(out, rel+e.Name())
			}
		}
		for _, e := range entries {
			if e.IsDir() && e.Name() != ".git" {
				walk(filepath.Join(dir, e.Name()), rel+e.Name()+"/")
			}
		}
	}
	walk(root, "")
	return out
}
