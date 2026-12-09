-- A fallback's own options, as JSON: its context, how many calls it answers at once, its
-- keep-alive and its reasoning effort, each the task's where it says none.  A fallback is
-- usually another server than the task's own model, which fixes another context and takes
-- another number of requests at once.  A column added, so that an older binary after a
-- rollback still reads the fallbacks, with the task's options as it did.
ALTER TABLE model_fallback ADD COLUMN options TEXT NOT NULL DEFAULT '{}';
