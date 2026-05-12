-- Add user consents table (SQLite)
-- Migration: 003_add_user_consents_sqlite.sql

CREATE TABLE user_consents (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    scopes TEXT NOT NULL,  -- JSON array of granted scopes
    granted_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    revoked_at INTEGER,
    FOREIGN KEY (user_id) REFERENCES global_users(id) ON DELETE CASCADE,
    FOREIGN KEY (client_id) REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
    UNIQUE(user_id, client_id)
);

-- Add indexes for performance
CREATE INDEX idx_user_consents_user_id ON user_consents(user_id);
CREATE INDEX idx_user_consents_client_id ON user_consents(client_id);
CREATE INDEX idx_user_consents_granted_at ON user_consents(granted_at);
CREATE INDEX idx_user_consents_revoked_at ON user_consents(revoked_at);
