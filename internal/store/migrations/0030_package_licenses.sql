-- The licences of each package a check found, as osv-scanner reads them from deps.dev: a JSON
-- list of SPDX expressions, null where the check recorded none.  A column added, so that an
-- older binary after a rollback still reads the inventories, without their licences.
ALTER TABLE inventory_package ADD COLUMN licenses TEXT;
