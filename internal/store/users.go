package store

import "strings"

// ValidLogin reports whether a login has the shape of one: an e-mail address, the one an
// identity provider vouches for.
func ValidLogin(login string) bool {
	user, domain, ok := strings.Cut(login, "@")
	return ok && user != "" && domain != "" && len(login) <= 254 &&
		!strings.ContainsAny(login, " \t\r\n/<>\"'") && !strings.Contains(domain, "@")
}

func scanUser(row rowScanner) (User, error) {
	var u User
	err := row.Scan(&u.Login, &u.AddedBy, &u.AddedAt)
	return u, err
}

// User is a login allowed to use the server by signing in, besides the owners the
// configuration names.  The table keeps the name it was created with, so that an older
// binary still reads it after a rollback.
type User struct {
	Login   string `json:"login"`
	AddedBy string `json:"added_by"`
	AddedAt string `json:"added_at"`
}

// Users lists the allowed logins, in order.
func (s *Store) Users() ([]User, error) {
	return queryList(s.db, scanUser, `SELECT login, added_by, added_at FROM tailnet_user ORDER BY login`)
}

// AddUser allows a login and reports whether it was not already allowed.  A login is
// compared without regard to case, as the sign-in compares it.
func (s *Store) AddUser(login, by string) (bool, error) {
	res, err := s.db.Exec(`INSERT INTO tailnet_user (login, added_by, added_at) VALUES (?, ?, ?)
		ON CONFLICT(login) DO NOTHING`, login, by, Now())
	if err != nil {
		return false, err
	}
	return affected(res)
}

// RemoveUser stops allowing a login and reports whether it was allowed.  The login's
// sessions and personal tokens end with it, so a person removed is out at once rather than when they expire,
// and so do the roles granted to it, its groups and its being an admin.
func (s *Store) RemoveUser(login string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM tailnet_user WHERE login = ?`, login)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	for _, statement := range []string{
		`DELETE FROM session WHERE login = ?`,
		`DELETE FROM role_grant WHERE login = ?`,
		`DELETE FROM group_member WHERE login = ?`,
		`DELETE FROM admin WHERE login = ?`,
		`DELETE FROM personal_token WHERE login = ?`,
	} {
		if _, err := tx.Exec(statement, login); err != nil {
			return false, err
		}
	}
	return n > 0, tx.Commit()
}

// UserAllowed reports whether a login is allowed.
func (s *Store) UserAllowed(login string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM tailnet_user WHERE login = ?`, login).Scan(&n)
	return n > 0, err
}
