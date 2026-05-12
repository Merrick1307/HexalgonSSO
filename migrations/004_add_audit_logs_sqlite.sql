-- Add audit logs table (SQLite)
-- Migration: 004_add_audit_logs_sqlite.sql

CREATE TABLE audit_logs (
    id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    user_id TEXT,
    client_id TEXT,
    ip_address TEXT,
    user_agent TEXT,
    details TEXT,  -- JSON stored as TEXT in SQLite
    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);

-- Add indexes for performance
CREATE INDEX idx_audit_logs_event_type ON audit_logs(event_type);
CREATE INDEX idx_audit_logs_user_id ON audit_logs(user_id);
CREATE INDEX idx_audit_logs_client_id ON audit_logs(client_id);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at);
CREATE INDEX idx_audit_logs_user_created ON audit_logs(user_id, created_at);
CREATE INDEX idx_audit_logs_client_created ON audit_logs(client_id, created_at);
