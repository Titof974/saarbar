package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Permissions a role may hold, each what it allows in a project it is granted on.
const (
	// PermRead reads the project: its repositories, threats, alerts and graph; asks of it
	// and follows its threats.  Any other permission implies it.
	PermRead = "read"
	// PermTriage records decisions on the project's threats.
	PermTriage = "triage"
	// PermNotes writes notes, which the project's readers read.
	PermNotes = "notes"
	// PermAlerts acknowledges, resolves and reopens alerts.
	PermAlerts = "alerts"
	// PermChecks asks for a check of a branch.
	PermChecks = "checks"
	// PermResearch plans and runs research campaigns on the project's assets.
	PermResearch = "research"
	// PermBranches adds, disables, enables and deletes branches.
	PermBranches = "branches"
	// PermNotify reads and changes who is notified of a branch: a chat webhook is a
	// credential.
	PermNotify = "notify"
	// PermSBOM uploads SBOMs and VEX documents, and removes VEX documents.
	PermSBOM = "sbom"
	// PermAccess grants and revokes roles on the project.
	PermAccess = "access"
)

// Permissions lists every permission, in the order the pages show them, with what each
// allows.
var Permissions = []PermissionInfo{
	{PermRead, "read the project, ask of it, follow its threats"},
	{PermTriage, "triage its threats"},
	{PermNotes, "write notes"},
	{PermAlerts, "acknowledge and resolve alerts"},
	{PermChecks, "ask for checks"},
	{PermResearch, "run research"},
	{PermBranches, "add, disable and delete branches"},
	{PermNotify, "set who is notified"},
	{PermSBOM, "upload SBOMs and VEX"},
	{PermAccess, "grant roles on the project"},
}

// PermissionInfo is a permission and what it allows.
type PermissionInfo struct {
	Name  string `json:"name"`
	Allow string `json:"allows"`
}

func validPermission(p string) bool {
	return slices.ContainsFunc(Permissions, func(i PermissionInfo) bool { return i.Name == p })
}

// Role is a named set of permissions.
type Role struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
	CreatedBy   string   `json:"created_by"`
	CreatedAt   string   `json:"created_at"`
}

// Roles lists the roles, by name, with their permissions in the order Permissions gives.
func (s *Store) Roles() ([]Role, error) {
	roles, err := queryList(s.db, func(row rowScanner) (Role, error) {
		var r Role
		err := row.Scan(&r.ID, &r.Name, &r.Description, &r.CreatedBy, &r.CreatedAt)
		return r, err
	}, `SELECT id, name, description, created_by, created_at FROM role ORDER BY name`)
	if err != nil {
		return nil, err
	}
	for i := range roles {
		if roles[i].Permissions, err = s.rolePermissions(roles[i].ID); err != nil {
			return nil, err
		}
	}
	return roles, nil
}

// RoleNamed reads a role, ErrNotFound when none has the name.
func (s *Store) RoleNamed(name string) (Role, error) {
	var r Role
	err := s.db.QueryRow(`SELECT id, name, description, created_by, created_at FROM role WHERE name = ?`,
		strings.TrimSpace(name)).Scan(&r.ID, &r.Name, &r.Description, &r.CreatedBy, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Role{}, ErrNotFound
	}
	if err != nil {
		return Role{}, err
	}
	r.Permissions, err = s.rolePermissions(r.ID)
	return r, err
}

func (s *Store) rolePermissions(id int64) ([]string, error) {
	held, err := queryAll(s.db, scanColumn[string], `SELECT permission FROM role_permission WHERE role_id = ?`, id)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, p := range Permissions {
		if slices.Contains(held, p.Name) {
			out = append(out, p.Name)
		}
	}
	return out, nil
}

// PutRole creates a role or changes one's description and permissions, and reports whether
// it was created.  A role allows reading whatever else it allows.
func (s *Store) PutRole(name, description string, permissions []string, by string) (bool, error) {
	name = strings.Join(strings.Fields(name), " ")
	if name == "" || len(name) > 40 {
		return false, errors.New("a role needs a name of 40 characters at most")
	}
	for _, p := range permissions {
		if !validPermission(p) {
			names := make([]string, len(Permissions))
			for i, i2 := range Permissions {
				names[i] = i2.Name
			}
			return false, fmt.Errorf("%q is no permission: one of %s", p, strings.Join(names, ", "))
		}
	}
	if len(permissions) > 0 && !slices.Contains(permissions, PermRead) {
		permissions = append(permissions, PermRead)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var id int64
	created := false
	err = tx.QueryRow(`SELECT id FROM role WHERE name = ?`, name).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		res, err := tx.Exec(`INSERT INTO role (name, description, created_by, created_at) VALUES (?, ?, ?, ?)`,
			name, strings.TrimSpace(description), by, Now())
		if err != nil {
			return false, err
		}
		if id, err = res.LastInsertId(); err != nil {
			return false, err
		}
		created = true
	case err != nil:
		return false, err
	default:
		if _, err := tx.Exec(`UPDATE role SET description = ? WHERE id = ?`, strings.TrimSpace(description), id); err != nil {
			return false, err
		}
	}
	if _, err := tx.Exec(`DELETE FROM role_permission WHERE role_id = ?`, id); err != nil {
		return false, err
	}
	for _, p := range permissions {
		if _, err := tx.Exec(`INSERT INTO role_permission (role_id, permission) VALUES (?, ?)
			ON CONFLICT DO NOTHING`, id, p); err != nil {
			return false, err
		}
	}
	return created, tx.Commit()
}

// DeleteRole deletes a role no grant gives, ErrInUse otherwise.
func (s *Store) DeleteRole(name string) error {
	r, err := s.RoleNamed(name)
	if err != nil {
		return err
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM role_grant WHERE role_id = ?`, r.ID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrInUse
	}
	_, err = s.db.Exec(`DELETE FROM role WHERE id = ?`, r.ID)
	return err
}

// Grant is a role given to a person or a group, on a project or on every project.
type Grant struct {
	ID   int64  `json:"id"`
	Role string `json:"role"`
	// Login or Group is who it is given to, the other empty.
	Login string `json:"login,omitempty"`
	Group string `json:"group,omitempty"`
	// ProjectID is the project it is given on, and Project its slug; none for every
	// project.
	ProjectID int64  `json:"-"`
	Project   string `json:"project,omitempty"`
	GrantedBy string `json:"granted_by"`
	GrantedAt string `json:"granted_at"`
}

const grantCols = `g.id, r.name, coalesce(g.login, ''), coalesce(u.name, ''), coalesce(g.project_id, 0),
	coalesce(p.slug, ''), g.granted_by, g.granted_at
	FROM role_grant g JOIN role r ON r.id = g.role_id
	LEFT JOIN user_group u ON u.id = g.group_id
	LEFT JOIN project p ON p.id = g.project_id`

// Grants lists the grants on a project and those on every project, or every grant when
// all is set.
func (s *Store) Grants(project int64, all bool) ([]Grant, error) {
	query, args := `SELECT `+grantCols+` WHERE g.project_id = ? OR g.project_id IS NULL`, []any{project}
	if all {
		query, args = `SELECT `+grantCols, nil
	}
	return queryList(s.db, func(row rowScanner) (Grant, error) {
		var g Grant
		err := row.Scan(&g.ID, &g.Role, &g.Login, &g.Group, &g.ProjectID, &g.Project, &g.GrantedBy, &g.GrantedAt)
		return g, err
	}, query+` ORDER BY p.slug, r.name, g.login, u.name`, args...)
}

// GrantByID reads a grant, ErrNotFound when there is none.
func (s *Store) GrantByID(id int64) (Grant, error) {
	var g Grant
	err := s.db.QueryRow(`SELECT `+grantCols+` WHERE g.id = ?`, id).Scan(&g.ID, &g.Role, &g.Login, &g.Group,
		&g.ProjectID, &g.Project, &g.GrantedBy, &g.GrantedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, ErrNotFound
	}
	return g, err
}

// AddGrant gives a role to a login or a group, on a project or, Unassigned, on every
// project, and returns the grant, ErrExists when it was given already.  A login given a role
// becomes a user of the server.
func (s *Store) AddGrant(role, login, group string, project int64, by string) (Grant, error) {
	r, err := s.RoleNamed(role)
	if errors.Is(err, ErrNotFound) {
		return Grant{}, fmt.Errorf("no role is called %q", role)
	}
	if err != nil {
		return Grant{}, err
	}
	var loginArg, groupArg, projectArg any
	switch {
	case (login == "") == (group == ""):
		return Grant{}, errors.New("give the role to a login or to a group")
	case login != "":
		loginArg = login
	default:
		g, err := s.GroupNamed(group)
		if errors.Is(err, ErrNotFound) {
			return Grant{}, fmt.Errorf("no group is called %q", group)
		}
		if err != nil {
			return Grant{}, err
		}
		groupArg = g.ID
	}
	if project != Unassigned {
		projectArg = project
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Grant{}, err
	}
	defer tx.Rollback()
	now := Now()
	res, err := tx.Exec(`INSERT INTO role_grant (role_id, login, group_id, project_id, granted_by, granted_at)
		VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`, r.ID, loginArg, groupArg, projectArg, by, now)
	if err != nil {
		return Grant{}, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return Grant{}, err
	} else if n == 0 {
		return Grant{}, ErrExists
	}
	id, err := res.LastInsertId()
	if err != nil {
		return Grant{}, err
	}
	if login != "" {
		if err := allowLogin(tx, login, by, now); err != nil {
			return Grant{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return Grant{}, err
	}
	return s.GrantByID(id)
}

// RemoveGrant takes a grant back.
func (s *Store) RemoveGrant(id int64) error {
	res, err := s.db.Exec(`DELETE FROM role_grant WHERE id = ?`, id)
	if err != nil {
		return err
	}
	return changed(res)
}

// Access is what a login may do: everything, as an admin, or what its grants and its
// groups' grants allow on each project and on every project.
type Access struct {
	Admin bool
	// Projects maps a project to the permissions held there, those held on every project
	// included.
	Projects map[int64]map[string]bool
	// Everywhere are the permissions held on every project.
	Everywhere map[string]bool
}

// AccessOf reads what a login may do.
func (s *Store) AccessOf(login string) (Access, error) {
	a := Access{Projects: map[int64]map[string]bool{}, Everywhere: map[string]bool{}}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM admin WHERE login = ?`, login).Scan(&n); err != nil {
		return a, err
	}
	a.Admin = n > 0
	for rows, err := range eachRow(s.db, `SELECT coalesce(g.project_id, 0), rp.permission
		FROM role_grant g JOIN role_permission rp ON rp.role_id = g.role_id
		WHERE g.login = ? OR g.group_id IN (SELECT group_id FROM group_member WHERE login = ?)`, login, login) {
		if err != nil {
			return a, err
		}
		var (
			project    int64
			permission string
		)
		if err := rows.Scan(&project, &permission); err != nil {
			return a, err
		}
		if project == Unassigned {
			a.Everywhere[permission] = true
			continue
		}
		if a.Projects[project] == nil {
			a.Projects[project] = map[string]bool{}
		}
		a.Projects[project][permission] = true
	}
	if len(a.Everywhere) > 0 {
		projects, err := s.Projects()
		if err != nil {
			return a, err
		}
		for _, p := range projects {
			if a.Projects[p.ID] == nil {
				a.Projects[p.ID] = map[string]bool{}
			}
			for perm := range a.Everywhere {
				a.Projects[p.ID][perm] = true
			}
		}
	}
	return a, nil
}

// Admins lists the admins, by login.
func (s *Store) Admins() ([]User, error) {
	return queryList(s.db, scanUser, `SELECT login, granted_by, granted_at FROM admin ORDER BY login`)
}

// SetAdmin makes a login an admin, or no longer one, and reports whether that changed
// anything.  An admin is a user of the server.
func (s *Store) SetAdmin(login string, admin bool, by string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var res sql.Result
	now := Now()
	if admin {
		res, err = tx.Exec(`INSERT INTO admin (login, granted_by, granted_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`,
			login, by, now)
		if err == nil {
			err = allowLogin(tx, login, by, now)
		}
	} else {
		res, err = tx.Exec(`DELETE FROM admin WHERE login = ?`, login)
	}
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, tx.Commit()
}

// allowLogin makes a login a user of the server, if it is not one already.
func allowLogin(tx *sql.Tx, login, by, at string) error {
	_, err := tx.Exec(`INSERT INTO tailnet_user (login, added_by, added_at) VALUES (?, ?, ?)
		ON CONFLICT(login) DO NOTHING`, login, by, at)
	return err
}
