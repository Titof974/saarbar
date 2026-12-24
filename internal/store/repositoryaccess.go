package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// RepositoryAccess is how the server reaches a repository an admin added by hand: the
// method, the kind of host, and the key or the credentials, sealed.
type RepositoryAccess struct {
	RepositoryID int64  `json:"-"`
	Repository   string `json:"repository"`
	// Address is what git clones.  It never holds a credential.
	Address   string `json:"address"`
	ProjectID int64  `json:"-"`
	Project   string `json:"project,omitempty"`
	// Method is ssh, token or password; Host is github, gitlab, gitea, forgejo, or empty
	// for another.
	Method   string `json:"method"`
	Host     string `json:"host"`
	Username string `json:"username,omitempty"`
	// Secret is the private key, the token or the password, sealed under the server's
	// secret key.  It never leaves the server.
	Secret string `json:"-"`
	// SecretHint is the token's or the password's last characters, which say which one is
	// held without giving it.
	SecretHint string `json:"secret_hint,omitempty"`
	// PublicKey is the public half of the key, which the host is given as a deploy key.
	PublicKey string `json:"public_key,omitempty"`
	// HostKeys are the SSH host's keys as found at the first contact, as known_hosts lines.
	HostKeys string `json:"-"`
	// Branches are the branches watched, a request's left out.
	Branches  []string `json:"branches"`
	CreatedBy string   `json:"created_by"`
	CreatedAt string   `json:"created_at"`
	UpdatedBy string   `json:"updated_by"`
	UpdatedAt string   `json:"updated_at"`
}

const accessCols = `p.id, p.name, p.repo_url, p.project_id,
	coalesce((SELECT slug FROM project WHERE id = p.project_id), ''),
	a.method, a.host, a.username, a.secret, a.secret_hint, a.public_key, a.host_keys,
	coalesce((SELECT group_concat(b.name, char(10)) FROM branch b
		WHERE b.repository_id = p.id AND b.source <> 'request'), ''),
	a.created_by, a.created_at, a.updated_by, a.updated_at`

func scanAccess(row interface{ Scan(...any) error }) (RepositoryAccess, error) {
	var a RepositoryAccess
	var branches string
	err := row.Scan(&a.RepositoryID, &a.Repository, &a.Address, &a.ProjectID, &a.Project,
		&a.Method, &a.Host, &a.Username, &a.Secret, &a.SecretHint, &a.PublicKey, &a.HostKeys,
		&branches, &a.CreatedBy, &a.CreatedAt, &a.UpdatedBy, &a.UpdatedAt)
	a.Branches = []string{}
	if branches != "" {
		a.Branches = strings.Split(branches, "\n")
		slices.Sort(a.Branches)
	}
	return a, err
}

// AddManualRepository keeps a repository an admin added by hand, in a project, with how it
// is reached.  ErrExists when its name or its address is another repository's.
func (s *Store) AddManualRepository(a RepositoryAccess) (RepositoryAccess, error) {
	if _, _, err := s.RepositoryByAddress(a.Address); err == nil {
		return RepositoryAccess{}, fmt.Errorf("%w: a repository at %s is already held", ErrExists, a.Address)
	} else if !errors.Is(err, ErrNotFound) {
		return RepositoryAccess{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return RepositoryAccess{}, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO repository (name, repo_url, project_id) VALUES (?, ?, ?)
		ON CONFLICT(name) DO NOTHING`, a.Repository, a.Address, a.ProjectID)
	if err != nil {
		return RepositoryAccess{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return RepositoryAccess{}, err
	} else if n == 0 {
		return RepositoryAccess{}, fmt.Errorf("%w: a repository is already called %s", ErrExists, a.Repository)
	}
	if a.RepositoryID, err = res.LastInsertId(); err != nil {
		return RepositoryAccess{}, err
	}
	now := Now()
	a.CreatedAt, a.UpdatedAt, a.UpdatedBy = now, now, a.CreatedBy
	if _, err := tx.Exec(`INSERT INTO repository_access (repository_id, method, host, username, secret,
		secret_hint, public_key, host_keys, created_by, created_at, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, a.RepositoryID, a.Method, a.Host, a.Username, a.Secret,
		a.SecretHint, a.PublicKey, a.HostKeys, a.CreatedBy, a.CreatedAt, a.UpdatedBy, a.UpdatedAt); err != nil {
		return RepositoryAccess{}, err
	}
	if err := tx.Commit(); err != nil {
		return RepositoryAccess{}, err
	}
	return s.RepositoryAccessNamed(a.Repository)
}

// RepositoryAccessNamed reads how the repository of a name is reached, ErrNotFound when
// it is none added by hand.
func (s *Store) RepositoryAccessNamed(name string) (RepositoryAccess, error) {
	a, err := scanAccess(s.db.QueryRow(`SELECT `+accessCols+`
		FROM repository p JOIN repository_access a ON a.repository_id = p.id WHERE p.name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return RepositoryAccess{}, ErrNotFound
	}
	return a, err
}

// ManualRepositories lists the repositories added by hand, by name.
func (s *Store) ManualRepositories() ([]RepositoryAccess, error) {
	return queryList(s.db, scanAccess, `SELECT `+accessCols+`
		FROM repository p JOIN repository_access a ON a.repository_id = p.id ORDER BY p.name`)
}

// UpdateRepositoryAccess replaces how a repository is reached: its host, its user, its
// secret and its public key, and the host keys, which a new key or address starts afresh.
func (s *Store) UpdateRepositoryAccess(a RepositoryAccess) error {
	res, err := s.db.Exec(`UPDATE repository_access SET host = ?, username = ?, secret = ?, secret_hint = ?,
		public_key = ?, host_keys = ?, updated_by = ?, updated_at = ? WHERE repository_id = ?`,
		a.Host, a.Username, a.Secret, a.SecretHint, a.PublicKey, a.HostKeys, a.UpdatedBy, Now(), a.RepositoryID)
	if err != nil {
		return err
	}
	return changed(res)
}

// RecordHostKeys keeps the keys an SSH host answered with at the first contact.  Keys
// already kept are never replaced from here: a host that changed its key is refused until
// an admin gives the repository a new start.
func (s *Store) RecordHostKeys(name, keys string) error {
	_, err := s.db.Exec(`UPDATE repository_access SET host_keys = ?
		WHERE host_keys = '' AND repository_id = (SELECT id FROM repository WHERE name = ?)`, keys, name)
	return err
}

// DeleteRepository removes a repository added by hand, every branch of it with what was
// recorded against them, and how it was reached.  ErrNotFound when no repository of that
// name was added by hand; one of the organization goes with its last branch instead.
func (s *Store) DeleteRepository(name string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRow(`SELECT p.id FROM repository p JOIN repository_access a ON a.repository_id = p.id
		WHERE p.name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	var branches []int64
	for rows, err := range eachRow(tx, `SELECT id FROM branch WHERE repository_id = ?`, id) {
		if err != nil {
			return err
		}
		var b int64
		if err := rows.Scan(&b); err != nil {
			return err
		}
		branches = append(branches, b)
	}
	for _, b := range branches {
		if _, err := deleteBranch(tx, b); err != nil {
			return err
		}
	}
	for _, statement := range []string{
		`DELETE FROM repository_access WHERE repository_id = ?`,
		`DELETE FROM tag_watch WHERE repository_id = ?`,
		`DELETE FROM repository WHERE id = ?`,
	} {
		if _, err := tx.Exec(statement, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
