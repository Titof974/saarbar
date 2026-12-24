package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// AuditTags is a repository's tags watched, its watch changed, or the watch stopped.
const AuditTags = "tags"

// ErrNotGitRepository is a repository with no address, an image watched or an SBOM subject,
// whose tags no watch can read.
var ErrNotGitRepository = errors.New("not a git repository")

// TagRule selects tags of a repository by the version their name carries.
type TagRule struct {
	// Pattern is the regular expression a tag's name has to match, and which takes the
	// version out of it: the group named version, the first group, or the whole match.
	// Empty is a version, with or without a v before it.
	Pattern string `json:"pattern"`
	// Range is the versions kept, as >=1.2.0 <2.0.0 || 3.x; empty keeps every one.
	Range string `json:"range"`
	// Latest is how many of the highest versions are kept, or of the lines Per names; 0
	// keeps every one.
	Latest int `json:"latest"`
	// Per counts the latest by line: major, minor or patch, the highest version of each
	// line standing for it.  Empty counts each version.
	Per string `json:"per"`
	// Prereleases keeps the versions marked as pre-releases, as 2.0.0-rc.1, which are
	// otherwise left out.
	Prereleases bool `json:"prereleases"`
}

// TagWatch is a git repository whose tags the server follows, as branches, by rules.
type TagWatch struct {
	RepositoryID int64 `json:"-"`
	// Repository is the name the dashboard shows it under.
	Repository string `json:"repository"`
	// Address is what the tags are read from, and the tags' branches cloned.
	Address   string    `json:"address"`
	ProjectID int64     `json:"-"`
	Project   string    `json:"project,omitempty"`
	Rules     []TagRule `json:"rules"`
	// Targets are given to each branch the watch adds.
	Targets []Target `json:"targets"`
	// Branches are the tags followed now, as branches.
	Branches []string `json:"branches"`
	// ListedAt is when the repository's tags were last read; ListError why that failed, and
	// ListNote what the reading left out.
	ListedAt  string `json:"listed_at,omitempty"`
	ListError string `json:"list_error,omitempty"`
	ListNote  string `json:"list_note,omitempty"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
	UpdatedBy string `json:"updated_by"`
	UpdatedAt string `json:"updated_at"`
}

const tagWatchCols = `p.id, p.name, p.repo_url, p.project_id, coalesce((SELECT slug FROM project WHERE id = p.project_id), ''),
	w.rules, w.targets,
	coalesce((SELECT group_concat(b.name, char(10)) FROM branch b WHERE b.repository_id = p.id AND b.source = 'tag'), ''),
	coalesce(w.listed_at, ''), coalesce(w.list_error, ''), coalesce(w.list_note, ''),
	w.created_by, w.created_at, w.updated_by, w.updated_at`

func scanTagWatch(row rowScanner) (TagWatch, error) {
	var w TagWatch
	var rules, targets, branches string
	err := row.Scan(&w.RepositoryID, &w.Repository, &w.Address, &w.ProjectID, &w.Project, &rules, &targets, &branches,
		&w.ListedAt, &w.ListError, &w.ListNote, &w.CreatedBy, &w.CreatedAt, &w.UpdatedBy, &w.UpdatedAt)
	if err != nil {
		return TagWatch{}, err
	}
	if err := json.Unmarshal([]byte(rules), &w.Rules); err != nil {
		return TagWatch{}, fmt.Errorf("the rules of %s: %w", w.Repository, err)
	}
	if err := json.Unmarshal([]byte(targets), &w.Targets); err != nil {
		return TagWatch{}, fmt.Errorf("the targets of %s: %w", w.Repository, err)
	}
	w.Branches = []string{}
	if branches != "" {
		w.Branches = strings.Split(branches, "\n")
		slices.Sort(w.Branches)
	}
	if w.Rules == nil {
		w.Rules = []TagRule{}
	}
	if w.Targets == nil {
		w.Targets = []Target{}
	}
	return w, nil
}

// TagWatches lists the repositories whose tags are watched within a scope, by name.
func (s *Store) TagWatches(scope Scope) ([]TagWatch, error) {
	where, args := scope.filter("p.project_id")
	return queryAll(s.db, scanTagWatch, `SELECT `+tagWatchCols+` FROM tag_watch w
		JOIN repository p ON p.id = w.repository_id WHERE 1 = 1`+where+` ORDER BY p.name`, args...)
}

// TagWatchNamed is the watch of the tags of the repository of a name, ErrNotFound when its
// tags are not watched.
func (s *Store) TagWatchNamed(name string) (TagWatch, error) {
	w, err := scanTagWatch(s.db.QueryRow(`SELECT `+tagWatchCols+` FROM tag_watch w
		JOIN repository p ON p.id = w.repository_id WHERE p.name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return TagWatch{}, ErrNotFound
	}
	return w, err
}

// rulesJSON is the rules as the store keeps them, which is also how a reading made for
// rules since changed is told apart.
func rulesJSON(rules []TagRule) (string, error) {
	if rules == nil {
		rules = []TagRule{}
	}
	out, err := json.Marshal(rules)
	return string(out), err
}

// PutTagWatch watches the tags of the repository of a name by rules, or changes the rules
// and the targets of its watch; it reports whether it made the watch.  ErrNotFound when the
// store holds no repository of that name, and ErrNotGitRepository when it has no address.
// The branches follow at the next reading of the repository's tags.
func (s *Store) PutTagWatch(w TagWatch, by string) (bool, error) {
	rules, err := rulesJSON(w.Rules)
	if err != nil {
		return false, err
	}
	targets, err := json.Marshal(cmpTargets(w.Targets))
	if err != nil {
		return false, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var id int64
	var address string
	var watched bool
	err = tx.QueryRow(`SELECT p.id, p.repo_url, EXISTS (SELECT 1 FROM tag_watch WHERE repository_id = p.id)
		FROM repository p WHERE p.name = ?`, w.Repository).Scan(&id, &address, &watched)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, ErrNotFound
	case err != nil:
		return false, err
	case address == "":
		return false, fmt.Errorf("%s: %w: it is an image watched or an SBOM subject", w.Repository, ErrNotGitRepository)
	}
	now := Now()
	if !watched {
		if _, err := tx.Exec(`INSERT INTO tag_watch (repository_id, rules, targets, created_by, created_at,
			updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)`, id, rules, string(targets), by, now, by, now); err != nil {
			return false, err
		}
		return true, tx.Commit()
	}
	// What the reading of the tags said is of the rules before.
	if _, err := tx.Exec(`UPDATE tag_watch SET rules = ?, targets = ?, listed_at = NULL, list_error = NULL,
		list_note = NULL, updated_by = ?, updated_at = ? WHERE repository_id = ?`,
		rules, string(targets), by, now, id); err != nil {
		return false, err
	}
	return false, tx.Commit()
}

// TagListing is what a reading of a repository's tags found: the tags the rules select, or
// why the repository could not be read, and what was left out.
type TagListing struct {
	// Watch is the watch as it was when the tags were read.
	Watch    TagWatch
	Branches []string
	Error    string
	Note     string
}

// SetTagBranches records a reading of a repository's tags.  A reading of a watch changed
// since is ErrWatchChanged, and changes nothing.  A reading that failed changes no branch.
// One that succeeded adds a branch, of source tag, for each tag followed that has none, with
// the watch's targets, and deletes the tags' branches no longer followed, with what was
// recorded against them; a branch disabled stays disabled.  The repository's other branches
// are left alone, and a tag of the name of one of them is left to it, which the note says.
// It returns the branches added and those deleted.
func (s *Store) SetTagBranches(repositoryID int64, l TagListing) (added, removed []string, err error) {
	read, err := rulesJSON(l.Watch.Rules)
	if err != nil {
		return nil, nil, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()
	var rules, targets string
	if err := tx.QueryRow(`SELECT rules, targets FROM tag_watch WHERE repository_id = ?`,
		repositoryID).Scan(&rules, &targets); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	// Rules changed while the tags were read select other tags than those read, and the
	// branches of the tags they now select would be deleted.
	if read != rules {
		return nil, nil, ErrWatchChanged
	}
	if l.Error == "" {
		var watch []Target
		if err := json.Unmarshal([]byte(targets), &watch); err != nil {
			return nil, nil, err
		}
		var taken []string
		added, removed, taken, err = followBranches(tx, repositoryID, SourceTag, l.Branches, watch)
		if err != nil {
			return nil, nil, err
		}
		if len(taken) > 0 {
			l.Note = strings.TrimPrefix(l.Note+"; ", "; ") + fmt.Sprintf("%d tags are the names of branches "+
				"checked otherwise, which they are left to: %s", len(taken), strings.Join(taken, ", "))
		}
	}
	if _, err := tx.Exec(`UPDATE tag_watch SET listed_at = ?, list_error = ?, list_note = ? WHERE repository_id = ?`,
		Now(), nullable(l.Error), nullable(l.Note), repositoryID); err != nil {
		return nil, nil, err
	}
	return added, removed, tx.Commit()
}

// DeleteTagWatch stops watching a repository's tags: the tags' branches go, with what was
// recorded against them, and the repository with them when nothing else holds it, as it goes
// with its last branch.  It returns the branches deleted, whose checkouts are the caller's to
// drop, and whether the repository went.  ErrNotFound when the repository's tags are not
// watched.
func (s *Store) DeleteTagWatch(name string) (branches []string, repositoryRemoved bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	var id int64
	err = tx.QueryRow(`SELECT p.id FROM repository p JOIN tag_watch w ON w.repository_id = p.id
		WHERE p.name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrNotFound
	}
	if err != nil {
		return nil, false, err
	}
	ids := map[string]int64{}
	for rows, err := range eachRow(tx, `SELECT id, name FROM branch WHERE repository_id = ? AND source = ?`, id, SourceTag) {
		if err != nil {
			return nil, false, err
		}
		var b int64
		var n string
		if err := rows.Scan(&b, &n); err != nil {
			return nil, false, err
		}
		ids[n] = b
	}
	for n, b := range ids {
		if _, err := deleteBranch(tx, b); err != nil {
			return nil, false, err
		}
		branches = append(branches, n)
	}
	slices.Sort(branches)
	if _, err := tx.Exec(`DELETE FROM tag_watch WHERE repository_id = ?`, id); err != nil {
		return nil, false, err
	}
	repositoryRemoved, err = dropOrphanRepository(tx, id)
	if err != nil {
		return nil, false, err
	}
	return branches, repositoryRemoved, tx.Commit()
}

// RepositoryAddress is the address the repository of a name is cloned from, empty for an
// image watched or an SBOM subject; ErrNotFound when the store holds no repository of that
// name.
func (s *Store) RepositoryAddress(name string) (string, error) {
	var address string
	err := s.db.QueryRow(`SELECT repo_url FROM repository WHERE name = ?`, name).Scan(&address)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return address, err
}

// GitRepository is a repository cloned from an address, whose tags may be watched.
type GitRepository struct {
	Name      string
	ProjectID int64
}

// GitRepositories lists the repositories with an address within a scope, by name: those of
// the organization and those added by hand, not the images watched nor the SBOM subjects.
func (s *Store) GitRepositories(scope Scope) ([]GitRepository, error) {
	where, args := scope.filter("p.project_id")
	return queryAll(s.db, func(row rowScanner) (GitRepository, error) {
		var r GitRepository
		err := row.Scan(&r.Name, &r.ProjectID)
		return r, err
	}, `SELECT p.name, p.project_id FROM repository p WHERE p.repo_url != ''`+where+` ORDER BY p.name`, args...)
}
