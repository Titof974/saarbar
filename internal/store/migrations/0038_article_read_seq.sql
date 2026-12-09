-- The order in which the model read the articles, for the article feed: another server
-- asks for what was read after the last number it took, and a reading done again takes a
-- new number, so that it is given again.  The articles read before are numbered by id.  A
-- column added, so that an older binary after a rollback still reads the articles.
ALTER TABLE article ADD COLUMN read_seq INTEGER;
UPDATE article SET read_seq = id WHERE state = 'extracted';
CREATE INDEX article_read_seq ON article (read_seq);
