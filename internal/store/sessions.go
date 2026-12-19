package store

import (
	"database/sql"
	"errors"
	"time"
)

// Session is a person signed in through an identity provider.  Its id is never stored, only
// the hash it is looked up by.
type Session struct {
	Login     string
	Name      string
	Provider  string
	CreatedAt time.Time
	SeenAt    time.Time
	ExpiresAt time.Time
}

// CreateSession records a session, and drops the ones whose time is up, which nothing else
// would remove.
func (s *Store) CreateSession(idHash string, session Session) error {
	now := Now()
	if _, err := s.db.Exec(`DELETE FROM session WHERE expires_at <= ?`, now); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT INTO session (id_hash, login, name, provider, created_at, seen_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, idHash, session.Login, session.Name, session.Provider,
		Stamp(session.CreatedAt), Stamp(session.SeenAt), Stamp(session.ExpiresAt))
	return err
}

// SessionByHash reads a session, ErrNotFound when there is none.  Whether it is still valid
// is the caller's to judge.
func (s *Store) SessionByHash(idHash string) (Session, error) {
	var (
		session                Session
		created, seen, expires string
	)
	err := s.db.QueryRow(`SELECT login, name, provider, created_at, seen_at, expires_at
		FROM session WHERE id_hash = ?`, idHash).Scan(
		&session.Login, &session.Name, &session.Provider, &created, &seen, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	for _, t := range []struct {
		raw string
		at  *time.Time
	}{{created, &session.CreatedAt}, {seen, &session.SeenAt}, {expires, &session.ExpiresAt}} {
		if *t.at, err = ParseTime(t.raw); err != nil {
			return Session{}, err
		}
	}
	return session, nil
}

// TouchSession records that a session was used.
func (s *Store) TouchSession(idHash string, at time.Time) error {
	_, err := s.db.Exec(`UPDATE session SET seen_at = ? WHERE id_hash = ?`, Stamp(at), idHash)
	return err
}

// DeleteSession ends a session.
func (s *Store) DeleteSession(idHash string) error {
	_, err := s.db.Exec(`DELETE FROM session WHERE id_hash = ?`, idHash)
	return err
}

// The kinds of audit event.
const (
	AuditSignIn        = "sign_in"
	AuditSignInRefused = "sign_in_refused"
	AuditSignOut       = "sign_out"
	AuditToken         = "main_token"
	// AuditProject is a project created, deleted, or a repository moved into one.
	AuditProject = "project"
	// AuditRole is a person given a role in a project, or taken out of one.
	AuditRole = "role"
	// AuditModels is a model provider added, changed or removed, or a task given a model.
	AuditModels = "models"
	// AuditArticles is an article source added, changed, paused, resumed or removed, a
	// change of how the article watch reads them, or an article it was asked to read at once.
	AuditArticles = "articles"
	// AuditRepositories is a repository added by hand, its key or credentials changed, or
	// the repository removed.
	AuditRepositories = "repositories"
	// AuditPersonalToken is a personal token made or revoked.
	AuditPersonalToken = "personal_token"
	// AuditNotifications is a test sent to a branch's target on request.
	AuditNotifications = "notifications"
)

// AuditEvent is something that happened to who may get in, or to what they may see.
type AuditEvent struct {
	At      string `json:"at"`
	Kind    string `json:"kind"`
	Login   string `json:"login"`
	Address string `json:"address"`
	Detail  string `json:"detail"`
}

// Audit records an event.
func (s *Store) Audit(kind, login, address, detail string) error {
	_, err := s.db.Exec(`INSERT INTO audit_event (at, kind, login, address, detail) VALUES (?, ?, ?, ?, ?)`,
		Now(), kind, login, address, detail)
	return err
}

// AuditEvents lists the latest events, the most recent first.
func (s *Store) AuditEvents(limit int) ([]AuditEvent, error) {
	return queryList(s.db, func(row rowScanner) (AuditEvent, error) {
		var e AuditEvent
		err := row.Scan(&e.At, &e.Kind, &e.Login, &e.Address, &e.Detail)
		return e, err
	}, `SELECT at, kind, login, address, detail FROM audit_event ORDER BY id DESC LIMIT ?`, limit)
}
