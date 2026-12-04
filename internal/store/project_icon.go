package store

import (
	"database/sql"
	"errors"
)

// MaxProjectIcon is how large a project's icon may be, in bytes.  It is shown at 36 pixels at
// most, and is kept in the database with everything else.
const MaxProjectIcon = 256 << 10

// Where a project's icon came from.
const (
	IconUpload   = "upload"
	IconGravatar = "gravatar"
)

// iconVersionLength is how many hexadecimal digits of the digest name a version of an icon.
const iconVersionLength = 16

// ProjectIcon is a project's picture, as it was saved.
type ProjectIcon struct {
	// Type is what the server told from the bytes, never what a name or a header said.
	Type string
	// Digest is the SHA-256 of the body, as Digest gives it.
	Digest string
	// Source is IconUpload or IconGravatar.
	Source string
	// Address is where a Gravatar came from, empty for an upload.  It can identify a person's
	// e-mail address through its hash, so it is never logged, and goes only to those holding
	// the access permission.
	Address string
	SetAt   string
	Body    []byte
}

// Version names what the icon holds, so that a new image is a new address.
func (i ProjectIcon) Version() string { return i.Digest[:min(iconVersionLength, len(i.Digest))] }

// IconInfo is what is known of an icon without reading it, which is all a page or a list needs
// to say that a project has one.
type IconInfo struct {
	Version string
	Type    string
	Source  string
	Address string
}

// PutProjectIcon gives a project its icon, replacing the one before: of two saves at once, the
// last wins whole.
func (s *Store) PutProjectIcon(project int64, icon ProjectIcon) error {
	_, err := s.db.Exec(`INSERT INTO project_icon (project, type, digest, source, address, set_at, body)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(project) DO UPDATE SET type = excluded.type, digest = excluded.digest,
		source = excluded.source, address = excluded.address, set_at = excluded.set_at, body = excluded.body`,
		project, icon.Type, icon.Digest, icon.Source, nullable(icon.Address), icon.SetAt, icon.Body)
	return err
}

// ProjectIcon reads a project's icon with its body, ErrNotFound when it has none.  Serving the
// image is what this is for: a page asks IconInfos.
func (s *Store) ProjectIcon(project int64) (ProjectIcon, error) {
	var icon ProjectIcon
	var address sql.NullString
	err := s.db.QueryRow(`SELECT type, digest, source, address, set_at, body FROM project_icon WHERE project = ?`,
		project).Scan(&icon.Type, &icon.Digest, &icon.Source, &address, &icon.SetAt, &icon.Body)
	if errors.Is(err, sql.ErrNoRows) {
		return ProjectIcon{}, ErrNotFound
	}
	icon.Address = address.String
	return icon, err
}

// DeleteProjectIcon takes a project's icon away, which leaves a project with none as it was.
func (s *Store) DeleteProjectIcon(project int64) error {
	_, err := s.db.Exec(`DELETE FROM project_icon WHERE project = ?`, project)
	return err
}

// IconInfos reads what is known of every icon, by project, leaving every body out.
func (s *Store) IconInfos() (map[int64]IconInfo, error) {
	out := map[int64]IconInfo{}
	for rows, err := range eachRow(s.db, `SELECT project, type, digest, source, address FROM project_icon`) {
		if err != nil {
			return nil, err
		}
		var project int64
		var icon ProjectIcon
		var address sql.NullString
		if err := rows.Scan(&project, &icon.Type, &icon.Digest, &icon.Source, &address); err != nil {
			return nil, err
		}
		out[project] = IconInfo{Version: icon.Version(), Type: icon.Type, Source: icon.Source, Address: address.String}
	}
	return out, nil
}
