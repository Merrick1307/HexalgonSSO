# Architecture

## Layers

- `app/domain`
  - entities and ports
- `app/application`
  - service orchestration and DTOs
- `app/adapters/persistence`
  - SQLite and PostgreSQL repository implementations
- `app/adapters/security`
  - password hashing, secret encryption, token signing, and token rotation helpers
- `app/adapters/web/fastapi`
  - HTTP routing, cookie handling, and Jinja-backed browser screens

## Main services

- `AuthenticationService`
  - local credential validation
  - MFA challenge creation and completion
  - consent gate after successful authentication
- `AuthorizationService`
  - browser authorization bootstrap
  - consent decision handling
  - authorization code issuance
- `TokenService`
  - authorization code exchange
  - refresh token exchange and rotation
- `UpstreamFederationService`
  - upstream provider discovery and callback handling
- `AdminAuthService`
  - admin login, logout, and bootstrap-user support

## Token signing design

The public contract remains `TokenSignerPort`.

The concrete adapter is `AsymmetricTokenSigner`, which:
- supports `RS256` and `ES256`
- loads the current primary key from `signing_keys`
- verifies tokens by `kid`
- exposes a multi-key JWKS document
- rotates keys when the primary key ages past the configured rotation window

Supporting persistence:
- `SigningKey` entity
- `SigningKeyRepositoryPort`
- SQLite and PostgreSQL signing key repositories

## Browser auth sequence

### Local login

1. `/oidc/authorize`
2. login screen if no active broker session
3. `/oidc/login`
4. optional `/oidc/mfa/totp`
5. consent screen if no active consent or requested scopes changed
6. authorization code redirect
7. `/oidc/token`

### Upstream login

1. `/oidc/authorize`
2. provider selection
3. `/oidc/upstream/start`
4. upstream IdP login
5. `/oidc/upstream/callback/{provider_id}`
6. local broker session creation
7. authorization code redirect
8. `/oidc/token`

### Refresh token rotation

1. client calls `/oidc/token` with `grant_type=refresh_token`
2. JWT is validated through the signer
3. repository confirms token record is still active
4. old refresh token is revoked
5. new refresh token is created and signed

## Admin plane

Admin authentication is cookie-based and independent of end-user broker sessions.

Admin capabilities currently include:
- upstream provider CRUD
- audit log access

Bootstrap is environment-driven and disabled unless explicit credentials are supplied.

## Data model additions beyond the original broker core

- `refresh_tokens`
- `user_consents`
- `audit_logs`
- `signing_keys`
- `admin_users`
- `admin_sessions`

## Important current constraints

- key rotation is triggered synchronously by runtime access, not by a background scheduler
- admin UI is still API-first; there is no dedicated browser admin frontend yet
- FastAPI startup still uses `on_event`, which is functional but deprecated upstream in favor of lifespan handlers
