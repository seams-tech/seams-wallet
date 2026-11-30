-- The version of a project's configuration. A change names the version that it read, so two
-- changes made from one read cannot undo each other.

ALTER TABLE checkout_projects ADD COLUMN config_version INTEGER NOT NULL DEFAULT 1;
