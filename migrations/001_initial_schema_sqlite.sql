-- Initial schema for HEXALGON SSO (SQLite)
-- Migration: 001_initial_schema_sqlite.sql

CREATE TABLE global_users (
    id TEXT PRIMARY KEY,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    first_name TEXT,
    last_name TEXT,
    email_verified INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE oidc_clients (
    client_id TEXT PRIMARY KEY,
    client_secret TEXT NOT NULL,
    name TEXT NOT NULL,
    redirect_uris TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE authorization_codes (
    code TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT,
    code_challenge_method TEXT,
    nonce TEXT,
    scope TEXT,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

CREATE TABLE global_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    session_jti TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);

CREATE TABLE user_totp_secrets (
    user_id TEXT PRIMARY KEY,
    encrypted_secret TEXT NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    updated_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);

CREATE TABLE mfa_challenges (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    state TEXT,
    nonce TEXT,
    code_challenge TEXT,
    code_challenge_method TEXT,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

CREATE TABLE upstream_oidc_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    issuer_url TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    client_secret TEXT NOT NULL,
    discovery_url TEXT,
    authorization_endpoint TEXT,
    token_endpoint TEXT,
    userinfo_endpoint TEXT,
    jwks_uri TEXT,
    scopes TEXT NOT NULL DEFAULT 'openid profile email',
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'client_secret_post',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);

CREATE TABLE upstream_identity_links (
    provider_id TEXT NOT NULL,
    external_subject TEXT NOT NULL,
    user_id TEXT NOT NULL,
    external_email TEXT,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now')),
    PRIMARY KEY (provider_id, external_subject)
);

CREATE TABLE upstream_auth_transactions (
    id TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    scope TEXT NOT NULL,
    state TEXT,
    nonce TEXT,
    code_challenge TEXT,
    code_challenge_method TEXT,
    upstream_state TEXT NOT NULL,
    upstream_nonce TEXT,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

-- Add indexes for performance
CREATE INDEX idx_global_users_email ON global_users(email);
CREATE INDEX idx_authorization_codes_client_user ON authorization_codes(client_id, user_id);
CREATE INDEX idx_authorization_codes_expires_at ON authorization_codes(expires_at);
CREATE INDEX idx_global_sessions_user_id ON global_sessions(user_id);
CREATE INDEX idx_global_sessions_expires_at ON global_sessions(expires_at);
CREATE INDEX idx_mfa_challenges_user_client ON mfa_challenges(user_id, client_id);
CREATE INDEX idx_mfa_challenges_expires_at ON mfa_challenges(expires_at);
CREATE INDEX idx_upstream_auth_transactions_expires_at ON upstream_auth_transactions(expires_at);
