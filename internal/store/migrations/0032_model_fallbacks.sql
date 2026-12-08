-- The models a task falls back on, in order, when its own refuses for now or cannot be
-- reached: a provider's model each, which take the task's effort, context and keep-alive.
-- A table added, so that an older binary after a rollback reads each task's own model, as
-- it did, without the fallbacks.
CREATE TABLE model_fallback (
  task     TEXT NOT NULL REFERENCES model_task(task) ON DELETE CASCADE,
  position INTEGER NOT NULL,
  provider INTEGER NOT NULL REFERENCES model_provider(id),
  model    TEXT NOT NULL,
  PRIMARY KEY (task, position)
);
