-- Add refresh tokens table (SQLite)
-- Migration: 002_add_refresh_tokens_sqlite.sql

CREATE TABLE refresh_tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    token_jti TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER,
    rotation_reason TEXT CHECK (rotation_reason IN ('login', 'rotation', 'revoke')),
    rotated_from_id TEXT,
    FOREIGN KEY (user_id) REFERENCES global_users(id) ON DELETE CASCADE,
    FOREIGN KEY (client_id) REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
    FOREIGN KEY (rotated_from_id) REFERENCES refresh_tokens(id) ON DELETE SET NULL
);

-- Add indexes for performance
CREATE INDEX idx_refresh_tokens_user_client ON refresh_tokens(user_id, client_id);
CREATE INDEX idx_refresh_tokens_token_jti ON refresh_tokens(token_jti);
CREATE INDEX idx_refresh_tokens_expires_at ON refresh_tokens(expires_at);
CREATE INDEX idx_refresh_tokens_revoked_at ON refresh_tokens(revoked_at);
CREATE INDEX idx_refresh_tokens_rotated_from_id ON refresh_tokens(rotated_from_id);
