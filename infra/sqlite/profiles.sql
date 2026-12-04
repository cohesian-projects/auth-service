ALTER TABLE users ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN version INTEGER NOT NULL DEFAULT 1 CHECK(version >= 1);

CREATE TABLE profile_source (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    source_id TEXT NOT NULL
) STRICT;

INSERT INTO profile_source(id, source_id) VALUES (1, lower(hex(randomblob(16))));

CREATE TABLE profile_changes (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id TEXT NOT NULL UNIQUE
) STRICT;

INSERT INTO profile_changes(user_id) SELECT id FROM users;

CREATE TRIGGER profile_user_insert AFTER INSERT ON users BEGIN
    INSERT OR REPLACE INTO profile_changes(user_id) VALUES (NEW.id);
END;

CREATE TRIGGER profile_user_update AFTER UPDATE ON users BEGIN
    INSERT OR REPLACE INTO profile_changes(user_id) VALUES (NEW.id);
END;

CREATE TRIGGER profile_user_delete AFTER DELETE ON users BEGIN
    INSERT OR REPLACE INTO profile_changes(user_id) VALUES (OLD.id);
END;

PRAGMA user_version = 1;
