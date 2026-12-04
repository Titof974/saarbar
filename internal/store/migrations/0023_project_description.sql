-- A project says in a sentence what it is, which its cards show under its name.
ALTER TABLE project ADD COLUMN description TEXT NOT NULL DEFAULT '';
