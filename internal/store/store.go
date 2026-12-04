// Package store holds the check history and the repositories and branches it references.
package store

import (
	"database/sql"
	"embed"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrations embed.FS

// TimeFormat is the ISO-8601 UTC representation used for every stored timestamp.
// It sorts identically as text and as time.
const TimeFormat = "2006-01-02T15:04:05Z"

// Store is the database handle.
type Store struct {
	db *sql.DB
	// vectors is the vector store over the same database, made when first asked for.
	vectorsOnce sync.Once
	vectors     *Vectors
}

// Open opens the database at path, creating it and its schema when absent.
func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)", filepath.Clean(path))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// SQLite takes one writer at a time; serializing here avoids SQLITE_BUSY.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

// DB is the database: for tests, and for what keeps its own tables in it, the threat
// graph.  It holds one connection, so a caller's transaction holds up every other.
func (s *Store) DB() *sql.DB { return s.db }

// migrate applies the embedded migrations that this database has not recorded, in the
// order their names sort.  Each runs in its own transaction, so a database left by an
// older binary is brought forward without reapplying what it already holds.
func (s *Store) migrate() error {
	if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS schema_migration (
		version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`); err != nil {
		return err
	}
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(files)
	for _, file := range files {
		version, err := versionOf(file)
		if err != nil {
			return err
		}
		var applied int
		if err := s.db.QueryRow(`SELECT count(*) FROM schema_migration WHERE version = ?`,
			version).Scan(&applied); err != nil {
			return err
		}
		if applied > 0 {
			continue
		}
		body, err := migrations.ReadFile(file)
		if err != nil {
			return err
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("applying %s: %w", file, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migration (version, applied_at) VALUES (?, ?)`,
			version, Now()); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// versionOf reads the number a migration file name starts with.
func versionOf(file string) (int, error) {
	name := strings.TrimPrefix(file, "migrations/")
	digits, _, _ := strings.Cut(name, "_")
	version, err := strconv.Atoi(digits)
	if err != nil {
		return 0, fmt.Errorf("migration %s: name does not start with a version", file)
	}
	return version, nil
}

// Now is the current time in the stored representation.
func Now() string { return time.Now().UTC().Format(TimeFormat) }

// Stamp renders t in the stored representation.
func Stamp(t time.Time) string { return t.UTC().Format(TimeFormat) }

// Day is the date of a time in the stored representation.
func Day(at string) string { return strings.SplitN(at, "T", 2)[0] }

// ParseTime reads a stored timestamp.
func ParseTime(s string) (time.Time, error) { return time.Parse(TimeFormat, s) }
