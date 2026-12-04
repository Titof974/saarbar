-- The version of the instructions a model was given to read an article, so that readings
-- made under different instructions are told apart.
ALTER TABLE article ADD COLUMN prompt TEXT;
