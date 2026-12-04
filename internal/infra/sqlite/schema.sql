CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY NOT NULL,
    email TEXT,
    email_confirmed_at INTEGER,
    CHECK (email_confirmed_at IS NULL OR email IS NOT NULL)
) STRICT;

CREATE TABLE IF NOT EXISTS credentials (
    user_id TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL UNIQUE,
    password_hash BLOB NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS service_providers (
    name TEXT PRIMARY KEY NOT NULL
) STRICT;

INSERT INTO service_providers(name) VALUES ('google'), ('apple'), ('facebook')
ON CONFLICT(name) DO NOTHING;

CREATE TABLE IF NOT EXISTS provider_identities (
    provider TEXT NOT NULL REFERENCES service_providers(name),
    subject TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (provider, subject),
    UNIQUE (user_id, provider)
) STRICT;

CREATE TABLE IF NOT EXISTS email_confirmations (
    user_id TEXT PRIMARY KEY NOT NULL REFERENCES credentials(user_id) ON DELETE CASCADE,
    digest BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS oauth_flows (
    state_digest BLOB PRIMARY KEY NOT NULL,
    browser_digest BLOB NOT NULL,
    provider TEXT NOT NULL REFERENCES service_providers(name),
    operation TEXT NOT NULL CHECK (operation IN ('register', 'authenticate')),
    nonce TEXT NOT NULL,
    pkce TEXT NOT NULL,
    expires_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS oauth_flows_expiration ON oauth_flows(expires_at);
