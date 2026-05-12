# API Reference

## Discovery and metadata

- `GET /.well-known/openid-configuration`
- `GET /oidc/jwks`

Notes:
- discovery now reports signing algorithms derived from the active JWKS set
- JWKS may contain more than one key during rotation windows

## End-user OIDC and browser flows

- `GET /oidc/authorize`
- `POST /oidc/login`
- `POST /oidc/mfa/totp`
- `POST /oidc/consent/grant`
- `POST /oidc/consent/deny`
- `POST /oidc/token`
- `POST /oidc/logout`
- `GET /oidc/userinfo`

Notes:
- `/oidc/authorize`, `/oidc/login`, and `/oidc/mfa/totp` participate in browser-driven HTML flows
- consent is now a first-class pause point in the local login flow
- `/oidc/token` supports `authorization_code` and `refresh_token`

## Upstream federation

- `GET /oidc/upstream/start`
- `GET /oidc/upstream/callback/{provider_id}`

## Admin API

- `POST /admin/login`
- `POST /admin/logout`
- `GET /admin/providers`
- `POST /admin/providers`
- `PUT /admin/providers/{provider_id}`
- `DELETE /admin/providers/{provider_id}`

Authentication:
- admin endpoints use an admin session cookie issued by `/admin/login`

## Audit API

- `GET /oidc/audit/logs`
- `GET /oidc/audit/logs/count`

Authentication:
- requires an authenticated admin with `view_audit_logs`

## Development bootstrap

Available only when `ENABLE_DEV_ENDPOINTS=true`:

- `POST /dev/users`
- `POST /dev/clients`
- `POST /dev/providers`
- `POST /dev/mfa/totp/enroll`
