package main

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS cve (
    rid INTEGER PRIMARY KEY,
    id TEXT UNIQUE,
    feed TEXT,
    description TEXT,
    published TEXT,
    cvss REAL,
    severity TEXT
);
CREATE INDEX IF NOT EXISTS cve_feed ON cve(feed);

CREATE TABLE IF NOT EXISTS product (
    id INTEGER PRIMARY KEY,
    vendor TEXT,
    product TEXT,
    UNIQUE(vendor, product)
);

CREATE TABLE IF NOT EXISTS cpe (
    product_id INTEGER,
    cve_rid INTEGER,
    feed TEXT,
    version TEXT,
    upd TEXT,
    vsi TEXT, vse TEXT, vei TEXT, vee TEXT
);
CREATE INDEX IF NOT EXISTS cpe_product ON cpe(product_id);

CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, added TEXT, name TEXT, ransomware TEXT);

CREATE TABLE IF NOT EXISTS exploit (
    id INTEGER PRIMARY KEY,
    source TEXT,
    ext_id TEXT,
    title TEXT,
    url TEXT,
    date TEXT,
    author TEXT,
    type TEXT,
    platform TEXT,
    verified INTEGER DEFAULT 0,
    stars INTEGER DEFAULT 0,
    path TEXT
);
CREATE INDEX IF NOT EXISTS exploit_source ON exploit(source, ext_id);

CREATE TABLE IF NOT EXISTS exploit_cve (exploit_id INTEGER, cve TEXT);
CREATE INDEX IF NOT EXISTS exploit_cve_cve ON exploit_cve(cve);
CREATE INDEX IF NOT EXISTS exploit_cve_eid ON exploit_cve(exploit_id);

CREATE VIRTUAL TABLE IF NOT EXISTS exploit_fts USING fts5(title);
`

func homeDir() string {
	path := os.Getenv("GRAVEDIGGER_HOME")
	if path == "" {
		user, err := os.UserHomeDir()
		if err != nil {
			user = "."
		}
		path = filepath.Join(user, ".gravedigger")
	}
	os.MkdirAll(path, 0o755)
	return path
}

func dbPath() string { return filepath.Join(homeDir(), "index.db") }

func openDB() (*sql.DB, error) {
	dsn := "file:" + filepath.ToSlash(dbPath()) +
		"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(10000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// querier is satisfied by both *sql.DB and *sql.Tx.
type querier interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
	Exec(query string, args ...any) (sql.Result, error)
}

func getMeta(q querier, key, fallback string) string {
	var value sql.NullString
	if err := q.QueryRow("SELECT value FROM meta WHERE key=?", key).Scan(&value); err != nil || !value.Valid {
		return fallback
	}
	return value.String
}

func setMeta(q querier, key, value string) error {
	_, err := q.Exec("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", key, value)
	return err
}

func isBuilt(db *sql.DB) bool {
	var one int
	return db.QueryRow("SELECT 1 FROM exploit LIMIT 1").Scan(&one) == nil
}

func count(q querier, query string, args ...any) int {
	var n int
	q.QueryRow(query, args...).Scan(&n)
	return n
}

// marks returns "?,?,?" for n placeholders.
func marks(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func chunk[T any](items []T, size int) [][]T {
	var out [][]T
	for i := 0; i < len(items); i += size {
		end := i + size
		if end > len(items) {
			end = len(items)
		}
		out = append(out, items[i:end])
	}
	return out
}

func anyArgs[T any](items []T) []any {
	out := make([]any, len(items))
	for i, v := range items {
		out[i] = v
	}
	return out
}
