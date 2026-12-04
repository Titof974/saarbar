package graph

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // the PostgreSQL driver, as database/sql's "pgx"
)

// Open opens the graph's store: the server's own database for SQLite, or the PostgreSQL
// the URL names, its tables created when absent.
func Open(ctx context.Context, backend, postgresURL string, own *sql.DB) (Store, error) {
	switch backend {
	case "", SQLite:
		return NewSQL(ctx, own, SQLite, false)
	case Postgres:
		db, err := sql.Open("pgx", postgresURL)
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(4)
		db.SetConnMaxIdleTime(5 * time.Minute)
		ping, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := db.PingContext(ping); err != nil {
			db.Close()
			return nil, fmt.Errorf("reaching the graph's PostgreSQL: %w", err)
		}
		s, err := NewSQL(ctx, db, Postgres, true)
		if err != nil {
			db.Close()
		}
		return s, err
	}
	return nil, fmt.Errorf("graph backend %q is neither %q nor %q", backend, SQLite, Postgres)
}
