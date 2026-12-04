package store

import (
	"database/sql"
	"errors"
	"time"
)

// PersonalToken is a token a person made for themselves.  The token itself is never kept:
// its hash finds it, and its hint, the first characters, tells it apart on the page.
type PersonalToken struct {
	ID         int64  `json:"id"`
	Login      string `json:"login"`
	Name       string `json:"name"`
	Hint       string `json:"hint"`
	CreatedAt  string `json:"created_at"`
	LastUsedAt string `json:"last_used_at,omitempty"`
}

// MaxPersonalTokens is how many tokens one person may hold, one per client being plenty.
const MaxPersonalTokens = 20

// ErrTooManyTokens is a person asking for a token beyond MaxPersonalTokens.
var ErrTooManyTokens = errors.New("too many tokens: revoke one you no longer use")

func scanPersonalToken(row rowScanner) (PersonalToken, error) {
	var t PersonalToken
	err := row.Scan(&t.ID, &t.Login, &t.Name, &t.Hint, &t.CreatedAt, &t.LastUsedAt)
	return t, err
}

const personalTokenColumns = `id, login, name, hint, created_at, last_used_at`

// CreatePersonalToken keeps a new token of a login's, by its hash.
func (s *Store) CreatePersonalToken(login, name, hash, hint string) (PersonalToken, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return PersonalToken{}, err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM personal_token WHERE login = ?`, login).Scan(&n); err != nil {
		return PersonalToken{}, err
	}
	if n >= MaxPersonalTokens {
		return PersonalToken{}, ErrTooManyTokens
	}
	t := PersonalToken{Login: login, Name: name, Hint: hint, CreatedAt: Now()}
	res, err := tx.Exec(`INSERT INTO personal_token (login, name, hash, hint, created_at) VALUES (?, ?, ?, ?, ?)`,
		login, name, hash, hint, t.CreatedAt)
	if err != nil {
		return PersonalToken{}, err
	}
	if t.ID, err = res.LastInsertId(); err != nil {
		return PersonalToken{}, err
	}
	return t, tx.Commit()
}

// PersonalTokenByHash finds a token by its hash, ErrNotFound when there is none.  Whether
// its person is still let in is the caller's to judge.
func (s *Store) PersonalTokenByHash(hash string) (PersonalToken, error) {
	t, err := scanPersonalToken(s.db.QueryRow(`SELECT `+personalTokenColumns+` FROM personal_token WHERE hash = ?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return PersonalToken{}, ErrNotFound
	}
	return t, err
}

// PersonalTokens lists a login's tokens, the newest first.
func (s *Store) PersonalTokens(login string) ([]PersonalToken, error) {
	return queryList(s.db, scanPersonalToken,
		`SELECT `+personalTokenColumns+` FROM personal_token WHERE login = ? ORDER BY id DESC`, login)
}

// DeletePersonalToken revokes one of a login's tokens, ErrNotFound when it has no such one.
func (s *Store) DeletePersonalToken(login string, id int64) error {
	res, err := s.db.Exec(`DELETE FROM personal_token WHERE id = ? AND login = ?`, id, login)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		err = ErrNotFound
	}
	return err
}

// TouchPersonalToken records when a token was last used.
func (s *Store) TouchPersonalToken(id int64, at time.Time) error {
	_, err := s.db.Exec(`UPDATE personal_token SET last_used_at = ? WHERE id = ?`, Stamp(at), id)
	return err
}
