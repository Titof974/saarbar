-- The kernel a machine runs and the newest one installed on it, by their releases as uname -r
-- prints them, from its last report.  A machine keeps running the kernel it started with
-- until it is rebooted, whatever has been installed since, and its packages alone do not say
-- so.  Empty is a machine whose script does not send its kernel yet, or, for the newest, one
-- where it cannot be told.
--
-- Columns added, so that an older binary after a rollback reads the table as before.
ALTER TABLE machine ADD COLUMN running_kernel TEXT NOT NULL DEFAULT '';
ALTER TABLE machine ADD COLUMN newest_kernel TEXT NOT NULL DEFAULT '';
