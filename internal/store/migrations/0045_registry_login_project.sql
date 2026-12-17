-- The projects whose images a registry's login reads.  A login was read with for every image
-- on its host, so that whoever may add branches to one project had another team's private
-- image read with the login an admin kept for that team.  A login now reads the images of
-- the projects it is given to, by project_id, 0 for what is in no project, and no other; the
-- others are read anonymously.  A login kept before this is given to no project, until an
-- admin gives it some.
--
-- A table of its own, so that an older binary after a rollback ignores it and reads with
-- each login for every project, as it did.  project_id names no project row, since 0 is
-- none: deleting a project deletes its rows here.
CREATE TABLE registry_login_project (
  host       TEXT NOT NULL REFERENCES registry_login(host) ON DELETE CASCADE,
  project_id INTEGER NOT NULL,
  PRIMARY KEY (host, project_id)
);
