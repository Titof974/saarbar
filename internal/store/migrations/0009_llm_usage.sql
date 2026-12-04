-- What reading an article cost and which model did: the tokens it read and wrote, and the
-- model the server says it ran, with its revision where the server gives one.  The
-- extractor column holds the model configured; this one the model that answered.
ALTER TABLE article ADD COLUMN model TEXT;
ALTER TABLE article ADD COLUMN input_tokens INTEGER;
ALTER TABLE article ADD COLUMN output_tokens INTEGER;
