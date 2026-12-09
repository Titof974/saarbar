-- The packages each article read reports affected, one row a package and range, so that a
-- new inventory is matched against every article already read by an indexed lookup rather
-- than by reading each article's JSON.  The article's packages column stays the source of
-- truth: this index is written with it, filled here from what is already read, and
-- rebuilt from it where an older binary read articles without writing it.  The id only
-- grows, so the highest one a branch was matched against says what it has yet to be.
CREATE TABLE article_package (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  article_id    INTEGER NOT NULL REFERENCES article(id) ON DELETE CASCADE,
  ecosystem     TEXT NOT NULL DEFAULT '',
  name          TEXT NOT NULL COLLATE NOCASE,
  introduced    TEXT NOT NULL DEFAULT '',
  fixed         TEXT NOT NULL DEFAULT '',
  last_affected TEXT NOT NULL DEFAULT '',
  versions      TEXT
);
CREATE INDEX article_package_lookup ON article_package (name, ecosystem);
CREATE INDEX article_package_article ON article_package (article_id);

INSERT INTO article_package (article_id, ecosystem, name, introduced, fixed, last_affected, versions)
SELECT a.id, coalesce(json_extract(p.value, '$.ecosystem'), ''), json_extract(p.value, '$.name'),
  coalesce(json_extract(p.value, '$.introduced'), ''), coalesce(json_extract(p.value, '$.fixed'), ''),
  coalesce(json_extract(p.value, '$.last_affected'), ''),
  CASE WHEN json_array_length(json_extract(p.value, '$.versions')) > 0
    THEN json_extract(p.value, '$.versions') END
FROM article a, json_each(a.packages) p
WHERE a.state = 'extracted' AND a.vulnerability = 1 AND json_valid(a.packages)
  AND coalesce(json_extract(p.value, '$.name'), '') != ''
ORDER BY a.id, p.key;
