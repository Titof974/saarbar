-- The hosts a forge's webhook acts for, comma-separated, as the settings page sets them.  A
-- delivery's signature says the forge sent it, not that the repository it names is on that
-- forge: without these, one forge's secret would have repositories on any host checked.
-- Empty is the forge's public host, github.com or gitlab.com, and no host for Gitea, which
-- has none.  A column added, so that an older binary after a rollback reads the table as
-- before.
ALTER TABLE incoming_webhook ADD COLUMN hosts TEXT NOT NULL DEFAULT '';
