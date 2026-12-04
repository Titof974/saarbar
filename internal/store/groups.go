package store

import (
	"database/sql"
	"errors"
	"strings"
)

// Group is a set of users that roles are granted to as to one person.
type Group struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Members     []string `json:"members"`
	CreatedBy   string   `json:"created_by"`
	CreatedAt   string   `json:"created_at"`
}

// Groups lists the groups, by name, with their members.
func (s *Store) Groups() ([]Group, error) {
	groups, err := queryList(s.db, func(row rowScanner) (Group, error) {
		var g Group
		err := row.Scan(&g.ID, &g.Name, &g.Description, &g.CreatedBy, &g.CreatedAt)
		return g, err
	}, `SELECT id, name, description, created_by, created_at FROM user_group ORDER BY name`)
	if err != nil {
		return nil, err
	}
	for i := range groups {
		if groups[i].Members, err = s.logins(`SELECT login FROM group_member WHERE group_id = ? ORDER BY login`,
			groups[i].ID); err != nil {
			return nil, err
		}
	}
	return groups, nil
}

// GroupNamed reads a group with its members, ErrNotFound when none has the name.
func (s *Store) GroupNamed(name string) (Group, error) {
	var g Group
	err := s.db.QueryRow(`SELECT id, name, description, created_by, created_at FROM user_group WHERE name = ?`,
		strings.TrimSpace(name)).Scan(&g.ID, &g.Name, &g.Description, &g.CreatedBy, &g.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Group{}, ErrNotFound
	}
	if err != nil {
		return Group{}, err
	}
	g.Members, err = s.logins(`SELECT login FROM group_member WHERE group_id = ? ORDER BY login`, g.ID)
	return g, err
}

func (s *Store) logins(query string, args ...any) ([]string, error) {
	return queryList(s.db, scanColumn[string], query, args...)
}

// AddGroup creates a group, ErrExists when its name is taken.
func (s *Store) AddGroup(name, description, by string) (Group, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" || len(name) > 40 {
		return Group{}, errors.New("a group needs a name of 40 characters at most")
	}
	res, err := s.db.Exec(`INSERT INTO user_group (name, description, created_by, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO NOTHING`, name, strings.TrimSpace(description), by, Now())
	if err != nil {
		return Group{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return Group{}, err
	} else if n == 0 {
		return Group{}, ErrExists
	}
	return s.GroupNamed(name)
}

// DeleteGroup deletes a group, with the roles granted to it.
func (s *Store) DeleteGroup(name string) error {
	res, err := s.db.Exec(`DELETE FROM user_group WHERE name = ?`, strings.TrimSpace(name))
	if err != nil {
		return err
	}
	return changed(res)
}

// AddToGroup puts a login in a group, and reports whether it was not in it.  A member of a
// group is a user of the server: one who was not becomes one.
func (s *Store) AddToGroup(group int64, login, by string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	now := Now()
	res, err := tx.Exec(`INSERT INTO group_member (group_id, login, added_by, added_at) VALUES (?, ?, ?, ?)
		ON CONFLICT DO NOTHING`, group, login, by, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := allowLogin(tx, login, by, now); err != nil {
		return false, err
	}
	return n > 0, tx.Commit()
}

// RemoveFromGroup takes a login out of a group, and reports whether it was in it.
func (s *Store) RemoveFromGroup(group int64, login string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM group_member WHERE group_id = ? AND login = ?`, group, login)
	if err != nil {
		return false, err
	}
	return affected(res)
}
