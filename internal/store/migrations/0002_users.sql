-- The tailnet users allowed to use the server, besides the owners the configuration names.
CREATE TABLE tailnet_user (
  login    TEXT PRIMARY KEY COLLATE NOCASE,
  added_by TEXT NOT NULL,
  added_at TEXT NOT NULL
);
