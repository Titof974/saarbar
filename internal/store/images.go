package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Which tags an image watch follows: every one, those a regular expression matches, one
// tag, or one digest.
const (
	WatchAll     = "all"
	WatchPattern = "pattern"
	WatchTag     = "tag"
	WatchDigest  = "digest"
)

// WatchModes lists the modes, in the order the page offers them.
var WatchModes = []string{WatchAll, WatchPattern, WatchTag, WatchDigest}

// AuditImages is an image watched, its watch changed, or the watch stopped; AuditRegistries
// is a registry's login kept, replaced or removed.
const (
	AuditImages     = "images"
	AuditRegistries = "registries"
)

// ErrNotImageWatch is a repository that is not an image's, which a watch cannot turn into
// one: a git repository, or an SBOM subject.
var ErrNotImageWatch = errors.New("not an image watch")

// ErrWatchChanged is a reading of an image's tags, or of a repository's, made for a watch
// changed since, which is dropped: the change reads the tags as the watch now says.
var ErrWatchChanged = errors.New("the watch changed since its tags were read")

// ImageWatch is an image the server watches, as a repository whose branches are its tags.
type ImageWatch struct {
	RepositoryID int64 `json:"-"`
	// Repository is the name the dashboard shows it under.
	Repository string `json:"repository"`
	ProjectID  int64  `json:"-"`
	Project    string `json:"project,omitempty"`
	// Reference is the image without a tag, as docker.io/library/nginx.
	Reference string `json:"image"`
	Mode      string `json:"mode"`
	// Pattern is the regular expression, the tag or the digest the mode follows.
	Pattern  string `json:"pattern,omitempty"`
	Platform string `json:"platform"`
	// Targets are given to each branch the watch adds.
	Targets []Target `json:"targets"`
	// Branches are the tags followed now, as branches.
	Branches []string `json:"branches"`
	// ListedAt is when the registry's tags were last read; ListError why that failed, and
	// ListNote what the reading left out.
	ListedAt  string `json:"listed_at,omitempty"`
	ListError string `json:"list_error,omitempty"`
	ListNote  string `json:"list_note,omitempty"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
	UpdatedBy string `json:"updated_by"`
	UpdatedAt string `json:"updated_at"`
}

const imageWatchCols = `p.id, p.name, p.project_id, coalesce((SELECT slug FROM project WHERE id = p.project_id), ''),
	w.reference, w.mode, w.pattern, w.platform, w.targets,
	coalesce((SELECT group_concat(b.name, char(10)) FROM branch b WHERE b.repository_id = p.id AND b.source = 'image'), ''),
	coalesce(w.listed_at, ''), coalesce(w.list_error, ''), coalesce(w.list_note, ''),
	w.created_by, w.created_at, w.updated_by, w.updated_at`

func scanImageWatch(row rowScanner) (ImageWatch, error) {
	var w ImageWatch
	var targets, branches string
	err := row.Scan(&w.RepositoryID, &w.Repository, &w.ProjectID, &w.Project, &w.Reference, &w.Mode, &w.Pattern,
		&w.Platform, &targets, &branches, &w.ListedAt, &w.ListError, &w.ListNote,
		&w.CreatedBy, &w.CreatedAt, &w.UpdatedBy, &w.UpdatedAt)
	if err != nil {
		return ImageWatch{}, err
	}
	if err := json.Unmarshal([]byte(targets), &w.Targets); err != nil {
		return ImageWatch{}, fmt.Errorf("the targets of %s: %w", w.Repository, err)
	}
	w.Branches = []string{}
	if branches != "" {
		w.Branches = strings.Split(branches, "\n")
		slices.Sort(w.Branches)
	}
	if w.Targets == nil {
		w.Targets = []Target{}
	}
	return w, nil
}

// ImageWatches lists the images watched within a scope, by name.
func (s *Store) ImageWatches(scope Scope) ([]ImageWatch, error) {
	where, args := scope.filter("p.project_id")
	return queryAll(s.db, scanImageWatch, `SELECT `+imageWatchCols+` FROM image_watch w
		JOIN repository p ON p.id = w.repository_id WHERE 1 = 1`+where+` ORDER BY p.name`, args...)
}

// ImageWatchNamed is the image watched under a name, ErrNotFound when none is.
func (s *Store) ImageWatchNamed(name string) (ImageWatch, error) {
	w, err := scanImageWatch(s.db.QueryRow(`SELECT `+imageWatchCols+` FROM image_watch w
		JOIN repository p ON p.id = w.repository_id WHERE p.name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return ImageWatch{}, ErrNotFound
	}
	return w, err
}

// PutImageWatch watches an image under a name, in the project given when the name is new,
// or changes what the watch of that name follows; it reports whether it made the watch.  A
// name a git repository or an SBOM subject goes by is refused.  The branches follow at the
// next reading of the registry's tags.
func (s *Store) PutImageWatch(project int64, w ImageWatch, by string) (bool, error) {
	targets, err := json.Marshal(cmpTargets(w.Targets))
	if err != nil {
		return false, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	now := Now()
	var id int64
	var address string
	var watched bool
	err = tx.QueryRow(`SELECT p.id, p.repo_url, EXISTS (SELECT 1 FROM image_watch WHERE repository_id = p.id)
		FROM repository p WHERE p.name = ?`, w.Repository).Scan(&id, &address, &watched)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, err := tx.Exec(`INSERT INTO repository (name, repo_url, project_id) VALUES (?, '', ?)`, w.Repository, project)
		if err != nil {
			return false, err
		}
		if id, err = res.LastInsertId(); err != nil {
			return false, err
		}
		if _, err := tx.Exec(`INSERT INTO image_watch (repository_id, reference, mode, pattern, platform, targets,
			created_by, created_at, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, w.Reference, w.Mode, w.Pattern, w.Platform, string(targets), by, now, by, now); err != nil {
			return false, err
		}
		return true, tx.Commit()
	case err != nil:
		return false, err
	case address != "":
		return false, fmt.Errorf("%s: %w: it is the git repository at %s", w.Repository, ErrNotImageWatch, address)
	case !watched:
		return false, fmt.Errorf("%s: %w: it is an SBOM subject", w.Repository, ErrNotImageWatch)
	}
	// What the reading of the tags said is of the image and the tags followed before.
	if _, err := tx.Exec(`UPDATE image_watch SET reference = ?, mode = ?, pattern = ?, platform = ?, targets = ?,
		listed_at = NULL, list_error = NULL, list_note = NULL, updated_by = ?, updated_at = ? WHERE repository_id = ?`,
		w.Reference, w.Mode, w.Pattern, w.Platform, string(targets), by, now, id); err != nil {
		return false, err
	}
	return false, tx.Commit()
}

// cmpTargets is the targets as JSON keeps them: none is an empty list, not null.
func cmpTargets(targets []Target) []Target {
	out := []Target{}
	for _, t := range targets {
		out = append(out, Target{Medium: t.Medium, Address: t.Address})
	}
	return out
}

// Listing is what a reading of an image's tags found: the branches the watch follows now,
// or why the registry could not be read, and what was left out.
type Listing struct {
	// Watch is the watch as it was when the tags were read.
	Watch    ImageWatch
	Branches []string
	Error    string
	Note     string
}

// SetImageBranches records a reading of an image's tags.  A reading of a watch changed since
// is ErrWatchChanged, and changes nothing.  A reading that failed changes no branch.  One that succeeded adds a branch for each tag followed that has none, with the
// watch's targets, and deletes the branches of the tags no longer followed, with what was
// recorded against them; a branch disabled stays disabled.  It returns the branches added
// and those deleted.
func (s *Store) SetImageBranches(repositoryID int64, l Listing) (added, removed []string, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	var targets string
	var now ImageWatch
	if err := tx.QueryRow(`SELECT targets, reference, mode, pattern, platform FROM image_watch WHERE repository_id = ?`,
		repositoryID).Scan(&targets, &now.Reference, &now.Mode, &now.Pattern, &now.Platform); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	// A watch changed while its tags were read follows other tags than those read, and the
	// branches of the tags it now follows would be deleted.
	if read := l.Watch; read.Reference != now.Reference || read.Mode != now.Mode || read.Pattern != now.Pattern ||
		read.Platform != now.Platform {
		return nil, nil, ErrWatchChanged
	}
	if _, err := tx.Exec(`UPDATE image_watch SET listed_at = ?, list_error = ?, list_note = ? WHERE repository_id = ?`,
		Now(), nullable(l.Error), nullable(l.Note), repositoryID); err != nil {
		return nil, nil, err
	}
	if l.Error != "" {
		return nil, nil, tx.Commit()
	}
	var watch []Target
	if err := json.Unmarshal([]byte(targets), &watch); err != nil {
		return nil, nil, err
	}
	added, removed, _, err = followBranches(tx, repositoryID, SourceImage, l.Branches, watch)
	if err != nil {
		return nil, nil, err
	}
	return added, removed, tx.Commit()
}

// followBranches gives a repository a branch of a source for each name followed that has
// none, with the targets given, and deletes its branches of that source no longer followed,
// with what was recorded against them; a branch disabled stays disabled.  A name a branch of
// another source holds is left to that branch, and returned as taken.
func followBranches(tx *sql.Tx, repositoryID int64, source string, names []string, targets []Target) (
	added, removed, taken []string, err error) {
	held := map[string]int64{}
	other := map[string]bool{}
	for rows, err := range eachRow(tx, `SELECT id, name, source FROM branch WHERE repository_id = ?`, repositoryID) {
		if err != nil {
			return nil, nil, nil, err
		}
		var id int64
		var name, of string
		if err := rows.Scan(&id, &name, &of); err != nil {
			return nil, nil, nil, err
		}
		if of == source {
			held[name] = id
		} else {
			other[name] = true
		}
	}
	for _, name := range names {
		if _, ok := held[name]; ok {
			continue
		}
		if other[name] {
			taken = append(taken, name)
			continue
		}
		res, err := tx.Exec(`INSERT INTO branch (repository_id, name, source) VALUES (?, ?, ?)`, repositoryID, name, source)
		if err != nil {
			return nil, nil, nil, err
		}
		id, err := res.LastInsertId()
		if err != nil {
			return nil, nil, nil, err
		}
		for _, t := range targets {
			if _, err := tx.Exec(`INSERT INTO notification_target (branch_id, medium, address) VALUES (?, ?, ?)
				ON CONFLICT(branch_id, medium, address) DO NOTHING`, id, t.Medium, t.Address); err != nil {
				return nil, nil, nil, err
			}
		}
		added = append(added, name)
	}
	for name, id := range held {
		if slices.Contains(names, name) {
			continue
		}
		if _, err := deleteBranch(tx, id); err != nil {
			return nil, nil, nil, err
		}
		removed = append(removed, name)
	}
	slices.Sort(removed)
	return added, removed, taken, nil
}

// DeleteImageWatch stops watching an image: its branches go, with what was recorded against
// them, and the repository with them.  ErrNotFound when no image is watched under the name.
func (s *Store) DeleteImageWatch(name string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRow(`SELECT p.id FROM repository p JOIN image_watch w ON w.repository_id = p.id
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
	for _, statement := range []string{`DELETE FROM image_watch WHERE repository_id = ?`, `DELETE FROM repository WHERE id = ?`} {
		if _, err := tx.Exec(statement, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RegistryLogin is the login a registry is read with, as the settings page keeps it.
// Secret is sealed: the store never holds it in clear.
type RegistryLogin struct {
	Host     string `json:"host"`
	Username string `json:"username"`
	Secret   string `json:"-"`
	// SecretHint is the secret's last characters, which tell one from another.
	SecretHint string `json:"secret_hint"`
	UpdatedBy  string `json:"updated_by"`
	UpdatedAt  string `json:"updated_at"`
	// ProjectIDs are the projects whose images it reads, Unassigned for what is in none, in
	// order; it reads no other's.
	ProjectIDs []int64 `json:"-"`
}

const registryLoginCols = `host, username, secret, secret_hint, updated_by, updated_at`

func scanRegistryLogin(row rowScanner) (RegistryLogin, error) {
	var l RegistryLogin
	err := row.Scan(&l.Host, &l.Username, &l.Secret, &l.SecretHint, &l.UpdatedBy, &l.UpdatedAt)
	return l, err
}

// RegistryLogins are the logins kept, by host, each with its projects.
func (s *Store) RegistryLogins() ([]RegistryLogin, error) {
	logins, err := queryAll(s.db, scanRegistryLogin, `SELECT `+registryLoginCols+` FROM registry_login ORDER BY host`)
	if err != nil {
		return nil, err
	}
	for i := range logins {
		if logins[i].ProjectIDs, err = s.registryLoginProjects(logins[i].Host); err != nil {
			return nil, err
		}
	}
	return logins, nil
}

// RegistryLoginOf is the login kept for a registry's host, with its projects, ErrNotFound
// when none is.
func (s *Store) RegistryLoginOf(host string) (RegistryLogin, error) {
	l, err := scanRegistryLogin(s.db.QueryRow(`SELECT `+registryLoginCols+` FROM registry_login WHERE host = ?`, host))
	if errors.Is(err, sql.ErrNoRows) {
		return RegistryLogin{}, ErrNotFound
	}
	if err != nil {
		return RegistryLogin{}, err
	}
	l.ProjectIDs, err = s.registryLoginProjects(host)
	return l, err
}

func (s *Store) registryLoginProjects(host string) ([]int64, error) {
	return queryAll(s.db, func(row rowScanner) (int64, error) {
		var id int64
		err := row.Scan(&id)
		return id, err
	}, `SELECT project_id FROM registry_login_project WHERE host = ? ORDER BY project_id`, host)
}

// SetRegistryLogin keeps a registry's login, replacing the one kept, given to its projects
// alone.
func (s *Store) SetRegistryLogin(l RegistryLogin) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO registry_login (`+registryLoginCols+`) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(host) DO UPDATE SET username = excluded.username, secret = excluded.secret,
		secret_hint = excluded.secret_hint, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		l.Host, l.Username, l.Secret, l.SecretHint, l.UpdatedBy, l.UpdatedAt); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM registry_login_project WHERE host = ?`, l.Host); err != nil {
		return err
	}
	for _, id := range l.ProjectIDs {
		if _, err := tx.Exec(`INSERT INTO registry_login_project (host, project_id) VALUES (?, ?)
			ON CONFLICT DO NOTHING`, l.Host, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteRegistryLogin removes a registry's login, ErrNotFound when none was kept.
func (s *Store) DeleteRegistryLogin(host string) error {
	res, err := s.db.Exec(`DELETE FROM registry_login WHERE host = ?`, host)
	if err != nil {
		return err
	}
	return changed(res)
}
