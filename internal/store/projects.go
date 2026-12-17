package store

import (
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Unassigned is the project of a repository no admin has put in a project yet: none, which
// only the owners and admins see.
const Unassigned int64 = 0

// Project groups repositories, and is what roles are granted on: a product, a client.
type Project struct {
	ID   int64  `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
	// Description says in a sentence what the project is, empty until someone does.
	Description string `json:"description"`
	// Members is how many people are given a role on the project, themselves or through a
	// group; those given one on every project are not counted.
	Members   int    `json:"members"`
	CreatedBy string `json:"created_by"`
	CreatedAt string `json:"created_at"`
}

// projectCols reads a project, with the people given a role on it counted.
const projectCols = `id, slug, name, description, coalesce(m.n, 0), created_by, created_at
	FROM project LEFT JOIN (
		SELECT project_id, count(DISTINCT login) AS n FROM (
			SELECT project_id, login FROM role_grant WHERE project_id IS NOT NULL AND login IS NOT NULL
			UNION
			SELECT g.project_id, gm.login FROM role_grant g JOIN group_member gm ON gm.group_id = g.group_id
				WHERE g.project_id IS NOT NULL)
		GROUP BY project_id) m ON m.project_id = project.id`

// MaxDescription is how long a project's description may be, in characters.
const MaxDescription = 280

func scanProject(row interface{ Scan(...any) error }) (Project, error) {
	var p Project
	err := row.Scan(&p.ID, &p.Slug, &p.Name, &p.Description, &p.Members, &p.CreatedBy, &p.CreatedAt)
	return p, err
}

// Scope limits what a query returns to the branches of some projects.  Its zero value is no
// project at all, so a scope forgotten shows nothing rather than everything.
type Scope struct {
	all      bool
	projects []int64
}

// Everywhere is every project and what is unassigned: what the server's own work and an
// admin see.
var Everywhere = Scope{all: true}

// Within is the scope of the projects given.
func Within(projects ...int64) Scope {
	ps := slices.Clone(projects)
	slices.Sort(ps)
	return Scope{projects: slices.Compact(ps)}
}

// All reports whether the scope is every project.
func (sc Scope) All() bool { return sc.all }

// Projects lists the projects of a scope that is not every project.
func (sc Scope) Projects() []int64 { return slices.Clone(sc.projects) }

// Has reports whether the scope holds a project.
func (sc Scope) Has(project int64) bool {
	return sc.all || slices.Contains(sc.projects, project)
}

// filter restricts a query to the scope, given the column holding a row's project: an SQL
// condition starting with " AND ", and its arguments.
func (sc Scope) filter(column string) (string, []any) {
	if sc.all {
		return "", nil
	}
	if len(sc.projects) == 0 {
		return " AND 0", nil
	}
	in, args := inList(sc.projects)
	return " AND " + column + " IN (" + in + ")", args
}

// slugPattern is what a project's slug may be: short, lower case, and safe in a path.
var slugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// ValidSlug reports whether a slug may name a project.
func ValidSlug(slug string) bool { return slugPattern.MatchString(slug) }

// Projects lists the projects, by slug.
func (s *Store) Projects() ([]Project, error) {
	return queryList(s.db, scanProject, `SELECT `+projectCols+` ORDER BY slug`)
}

// ProjectBySlug reads a project, ErrNotFound when none has the slug.
func (s *Store) ProjectBySlug(slug string) (Project, error) {
	return s.project(`slug = ?`, slug)
}

// ProjectByID reads a project, ErrNotFound when none has the id, Unassigned's included.
func (s *Store) ProjectByID(id int64) (Project, error) {
	return s.project(`id = ?`, id)
}

func (s *Store) project(where string, arg any) (Project, error) {
	p, err := scanProject(s.db.QueryRow(`SELECT `+projectCols+` WHERE project.`+where, arg))
	if errors.Is(err, sql.ErrNoRows) {
		return Project{}, ErrNotFound
	}
	return p, err
}

// AddProject creates a project, ErrExists when its slug is taken.
func (s *Store) AddProject(slug, name, by string) (Project, error) {
	if !ValidSlug(slug) {
		return Project{}, fmt.Errorf("%q is no project slug: lower-case letters, digits and dashes, "+
			"40 at most, starting with a letter or a digit", slug)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = slug
	}
	p := Project{Slug: slug, Name: name, CreatedBy: by, CreatedAt: Now()}
	res, err := s.db.Exec(`INSERT INTO project (slug, name, created_by, created_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(slug) DO NOTHING`, p.Slug, p.Name, p.CreatedBy, p.CreatedAt)
	if err != nil {
		return Project{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return Project{}, err
	} else if n == 0 {
		return Project{}, ErrExists
	}
	p.ID, err = res.LastInsertId()
	return p, err
}

// RenameProject changes a project's name.
func (s *Store) RenameProject(id int64, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New("a project needs a name")
	}
	res, err := s.db.Exec(`UPDATE project SET name = ? WHERE id = ?`, name, id)
	if err != nil {
		return err
	}
	return changed(res)
}

// DescribeProject changes what a project says it is; an empty description takes it away.
func (s *Store) DescribeProject(id int64, description string) error {
	description = strings.Join(strings.Fields(description), " ")
	if n := len([]rune(description)); n > MaxDescription {
		return fmt.Errorf("a project's description is %d characters at most, not %d", MaxDescription, n)
	}
	res, err := s.db.Exec(`UPDATE project SET description = ? WHERE id = ?`, description, id)
	if err != nil {
		return err
	}
	return changed(res)
}

// DeleteProject deletes a project that holds no repository, with the roles granted on it,
// its notes and its research.
func (s *Store) DeleteProject(id int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM repository WHERE project_id = ?`, id).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrInUse
	}
	for _, statement := range []string{
		`DELETE FROM threat_note WHERE project_id = ?`,
		`DELETE FROM research_campaign WHERE project_id = ?`,
		// No key ties a login's projects to them, since what is in none is one of them.
		`DELETE FROM registry_login_project WHERE project_id = ?`,
	} {
		if _, err := tx.Exec(statement, id); err != nil {
			return err
		}
	}
	res, err := tx.Exec(`DELETE FROM project WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if err := changed(res); err != nil {
		return err
	}
	return tx.Commit()
}

// RepositoryProject returns the project of the repository stored under a name, ErrNotFound
// when none is.
func (s *Store) RepositoryProject(name string) (int64, error) {
	_, project, err := s.RepositoryNamed(name)
	return project, err
}

// RepositoryNamed returns the id and the project of the repository stored under a name,
// ErrNotFound when none is.
func (s *Store) RepositoryNamed(name string) (id, project int64, err error) {
	err = s.db.QueryRow(`SELECT id, project_id FROM repository WHERE name = ?`, name).Scan(&id, &project)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, 0, ErrNotFound
	}
	return id, project, err
}

// MoveRepository puts a repository, and so every branch of it, in a project, or makes it
// unassigned again.
func (s *Store) MoveRepository(repositoryID, project int64) error {
	if project != Unassigned {
		if _, err := s.ProjectByID(project); err != nil {
			return err
		}
	}
	res, err := s.db.Exec(`UPDATE repository SET project_id = ? WHERE id = ?`, project, repositoryID)
	if err != nil {
		return err
	}
	return changed(res)
}
