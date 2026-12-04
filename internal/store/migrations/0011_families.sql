-- What tells an article derived from another, kept when it is read: a fingerprint of its
-- text (a SimHash, not the text) and the addresses it links to.
ALTER TABLE article ADD COLUMN fingerprint TEXT;
ALTER TABLE article ADD COLUMN links TEXT;

-- The source family each article belongs to, named by its earliest article, with the
-- signals that put it there and the version of the rules that grouped it.  Rebuilt whole
-- each time, the grouping being a function of the articles.
CREATE TABLE article_family (
  article_id  INTEGER PRIMARY KEY REFERENCES article(id) ON DELETE CASCADE,
  family      INTEGER NOT NULL,
  signals     TEXT NOT NULL,
  policy      TEXT NOT NULL,
  resolved_at TEXT NOT NULL
);
CREATE INDEX article_family_by_family ON article_family (family);
