package store

import (
	"fmt"
	"slices"
	"strings"
)

// Note is an analyst's internal note on a threat: discussion, kept apart from the evidence,
// within the project it was written in.
type Note struct {
	ID int64 `json:"id"`
	// ProjectID is the project it was written in, and Project its slug: only that
	// project's members read it.
	ProjectID int64  `json:"-"`
	Project   string `json:"project"`
	// IDs are the names the threat went by when noted, by which it is found later.
	IDs  []string `json:"ids"`
	Body string   `json:"body"`
	By   string   `json:"by"`
	At   string   `json:"at"`
}

// AddNote records a note in a project on the threat known by the names; one in Unassigned
// is the admins'.
func (s *Store) AddNote(project int64, names []string, body, by string) (Note, error) {
	p := Project{ID: Unassigned}
	if project != Unassigned {
		var err error
		if p, err = s.ProjectByID(project); err != nil {
			return Note{}, err
		}
	}
	n := Note{ProjectID: p.ID, Project: p.Slug, IDs: keys(names), Body: strings.TrimSpace(body), By: by, At: Now()}
	if n.Body == "" {
		return Note{}, fmt.Errorf("the note is empty")
	}
	if len(n.IDs) == 0 {
		return Note{}, fmt.Errorf("the note names no threat")
	}
	ids, err := toJSON(n.IDs)
	if err != nil {
		return Note{}, err
	}
	res, err := s.db.Exec(`INSERT INTO threat_note (project_id, ids, body, by, at) VALUES (?, ?, ?, ?, ?)`,
		n.ProjectID, ids, n.Body, by, n.At)
	if err != nil {
		return Note{}, err
	}
	n.ID, err = res.LastInsertId()
	return n, err
}

// Notes returns the notes of the scope's projects on the threat known by any of the names,
// oldest first.
func (s *Store) Notes(scope Scope, names []string) ([]Note, error) {
	where, args := scope.filter("n.project_id")
	wanted := keys(names)
	var out []Note
	for rows, err := range eachRow(s.db, `SELECT n.id, n.project_id, coalesce(p.slug, ''), n.ids, n.body, n.by, n.at
		FROM threat_note n LEFT JOIN project p ON p.id = n.project_id WHERE 1 = 1`+where+` ORDER BY n.id`, args...) {
		if err != nil {
			return nil, err
		}
		var n Note
		var ids string
		if err := rows.Scan(&n.ID, &n.ProjectID, &n.Project, &ids, &n.Body, &n.By, &n.At); err != nil {
			return nil, err
		}
		FromJSON(ids, &n.IDs)
		if slices.ContainsFunc(n.IDs, func(id string) bool { return slices.Contains(wanted, id) }) {
			out = append(out, n)
		}
	}
	return out, nil
}

// Marks are what a reader marked of the threats, by name: read, and followed.
type Marks struct {
	Read     map[string]bool
	Followed map[string]bool
}

// Of reports what is marked of the threat known by the names.
func (m Marks) Of(names []string) (read, followed bool) {
	for _, n := range keys(names) {
		read = read || m.Read[n]
		followed = followed || m.Followed[n]
	}
	return read, followed
}

// MarksOf returns a reader's marks.
func (s *Store) MarksOf(login string) (Marks, error) {
	m := Marks{Read: map[string]bool{}, Followed: map[string]bool{}}
	for rows, err := range eachRow(s.db, `SELECT name, read_at IS NOT NULL, followed FROM threat_mark WHERE login = ?`, login) {
		if err != nil {
			return m, err
		}
		var name string
		var read, followed bool
		if err := rows.Scan(&name, &read, &followed); err != nil {
			return m, err
		}
		m.Read[name], m.Followed[name] = read, followed
	}
	return m, nil
}

// MarkRead records that a reader read the threat known by the names.
func (s *Store) MarkRead(login string, names []string) error {
	return s.mark(login, names, `INSERT INTO threat_mark (login, name, read_at) VALUES (?, ?, ?)
		ON CONFLICT(login, name) DO UPDATE SET read_at = excluded.read_at`, Now())
}

// Follow records whether a reader follows the threat known by the names.
func (s *Store) Follow(login string, names []string, followed bool) error {
	return s.mark(login, names, `INSERT INTO threat_mark (login, name, followed) VALUES (?, ?, ?)
		ON CONFLICT(login, name) DO UPDATE SET followed = excluded.followed`, followed)
}

func (s *Store) mark(login string, names []string, statement string, value any) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, n := range keys(names) {
		if _, err := tx.Exec(statement, login, n, value); err != nil {
			return err
		}
	}
	return tx.Commit()
}
