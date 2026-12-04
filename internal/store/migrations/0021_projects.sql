-- A project is who may see what: every repository belongs to one, an SBOM subject's and a
-- Dependency-Track project's included, and people see the projects they are members of,
-- each with a role.  The platform admins, the configuration's owners, see every project.
CREATE TABLE project (
  id         INTEGER PRIMARY KEY,
  slug       TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name       TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- Everything the server held before projects was the security team's: it becomes the
-- first project, which new repositories go to when nothing says which.
INSERT INTO project (id, slug, name, created_by, created_at)
  VALUES (1, 'canary', 'Canary', 'migration', strftime('%Y-%m-%dT%H:%M:%SZ', 'now'));

-- SQLite adds no column that references another table with a default other than null, so
-- the reference is the store's to keep: a project with repositories is never deleted.
ALTER TABLE repository ADD COLUMN project_id INTEGER NOT NULL DEFAULT 1;
CREATE INDEX repository_by_project ON repository (project_id);

-- A person's role in a project: viewer, analyst, security_admin or project_admin, each
-- allowed what the one before is and more.
CREATE TABLE project_member (
  project_id INTEGER NOT NULL REFERENCES project(id) ON DELETE CASCADE,
  login      TEXT NOT NULL COLLATE NOCASE,
  role       TEXT NOT NULL,
  added_by   TEXT NOT NULL,
  added_at   TEXT NOT NULL,
  PRIMARY KEY (project_id, login)
);
CREATE INDEX project_member_by_login ON project_member (login);

-- The users the server allowed are the security team, analysts of the first project.
INSERT INTO project_member (project_id, login, role, added_by, added_at)
  SELECT 1, login, 'analyst', 'migration', strftime('%Y-%m-%dT%H:%M:%SZ', 'now') FROM tailnet_user;

-- A note is discussion within a project, which the threat it is on may span.
ALTER TABLE threat_note ADD COLUMN project_id INTEGER NOT NULL DEFAULT 1;
CREATE INDEX threat_note_by_project ON threat_note (project_id);

-- A research campaign searches about a project's assets, and what it finds is that
-- project's.
ALTER TABLE research_campaign ADD COLUMN project_id INTEGER NOT NULL DEFAULT 1;

-- A decision no longer reaches every branch of the server, only those of its project.
UPDATE triage SET scope = 'project' WHERE scope = 'organization';
