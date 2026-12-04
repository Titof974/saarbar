-- A role is a set of permissions, which the admins define; a grant gives a role to a person
-- or to a group, on one project or on every project.  What a person may do in a project is
-- what all their grants and their groups' grants allow there.
CREATE TABLE role (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  created_by  TEXT NOT NULL,
  created_at  TEXT NOT NULL
);

CREATE TABLE role_permission (
  role_id    INTEGER NOT NULL REFERENCES role(id) ON DELETE CASCADE,
  permission TEXT NOT NULL,
  PRIMARY KEY (role_id, permission)
);

-- The roles to start from, which the admins change as they see fit.
INSERT INTO role (id, name, description, created_by, created_at) VALUES
  (1, 'viewer', 'Reads the project, asks of it and follows its threats.', 'migration', strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
  (2, 'analyst', 'Also triages, writes notes, deals with alerts, asks for checks and runs research.', 'migration', strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
  (3, 'security admin', 'Also adds and removes branches, uploads SBOMs and VEX, and sets who is notified.', 'migration', strftime('%Y-%m-%dT%H:%M:%SZ', 'now')),
  (4, 'project admin', 'Also chooses who has which role in the project.', 'migration', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));
INSERT INTO role_permission (role_id, permission) VALUES
  (1, 'read'),
  (2, 'read'), (2, 'triage'), (2, 'notes'), (2, 'alerts'), (2, 'checks'), (2, 'research'),
  (3, 'read'), (3, 'triage'), (3, 'notes'), (3, 'alerts'), (3, 'checks'), (3, 'research'),
  (3, 'branches'), (3, 'notify'), (3, 'sbom'),
  (4, 'read'), (4, 'triage'), (4, 'notes'), (4, 'alerts'), (4, 'checks'), (4, 'research'),
  (4, 'branches'), (4, 'notify'), (4, 'sbom'), (4, 'access');

-- Groups of users, which a role is granted to as to one person.
CREATE TABLE user_group (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE COLLATE NOCASE,
  description TEXT NOT NULL DEFAULT '',
  created_by  TEXT NOT NULL,
  created_at  TEXT NOT NULL
);

CREATE TABLE group_member (
  group_id INTEGER NOT NULL REFERENCES user_group(id) ON DELETE CASCADE,
  login    TEXT NOT NULL COLLATE NOCASE,
  added_by TEXT NOT NULL,
  added_at TEXT NOT NULL,
  PRIMARY KEY (group_id, login)
);
CREATE INDEX group_member_by_login ON group_member (login);

-- A role given to a person (login) or a group, on a project, or on every project when
-- project_id is null.
CREATE TABLE role_grant (
  id         INTEGER PRIMARY KEY,
  role_id    INTEGER NOT NULL REFERENCES role(id) ON DELETE CASCADE,
  login      TEXT COLLATE NOCASE,
  group_id   INTEGER REFERENCES user_group(id) ON DELETE CASCADE,
  project_id INTEGER REFERENCES project(id) ON DELETE CASCADE,
  granted_by TEXT NOT NULL,
  granted_at TEXT NOT NULL,
  CHECK ((login IS NULL) <> (group_id IS NULL))
);
CREATE UNIQUE INDEX role_grant_once ON role_grant
  (role_id, coalesce(login, ''), coalesce(group_id, 0), coalesce(project_id, 0));
CREATE INDEX role_grant_by_login ON role_grant (login);

-- The admins, who oversee everything; the owners the configuration names grant it.
CREATE TABLE admin (
  login      TEXT PRIMARY KEY COLLATE NOCASE,
  granted_by TEXT NOT NULL,
  granted_at TEXT NOT NULL
);

-- What the members had in the first project, they keep on every project, as the role of
-- that name.
INSERT INTO role_grant (role_id, login, project_id, granted_by, granted_at)
  SELECT r.id, m.login, NULL, 'migration', m.added_at
  FROM project_member m
  JOIN role r ON r.name = replace(m.role, '_', ' ');
DROP TABLE project_member;

-- The first project was the company, not a project: what it held is unassigned, which the
-- owners and admins alone see until they put it in a project.  Project 0 is none.
UPDATE repository SET project_id = 0
  WHERE project_id = 1 AND EXISTS (SELECT 1 FROM project WHERE id = 1 AND created_by = 'migration');
UPDATE threat_note SET project_id = 0
  WHERE project_id = 1 AND EXISTS (SELECT 1 FROM project WHERE id = 1 AND created_by = 'migration');
UPDATE research_campaign SET project_id = 0
  WHERE project_id = 1 AND EXISTS (SELECT 1 FROM project WHERE id = 1 AND created_by = 'migration');
DELETE FROM project WHERE id = 1 AND created_by = 'migration';
