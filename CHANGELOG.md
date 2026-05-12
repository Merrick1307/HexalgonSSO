# Changelog

## 0.1.0

Initial release of HEXALGON SSO. This release contains the full current codebase and feature set.

### Core Features
- **OIDC Authorization Code Flow** with PKCE support
- **Local Authentication** with username/password login
- **Multi-Factor Authentication** with TOTP support
- **User Consent Management** with persistent storage and enforceable consent flows
- **Refresh Token Rotation** with automatic rotation and replay protection
- **Upstream Federation** for social login and enterprise SSO integration
- **Comprehensive Audit Logging** with searchable endpoints and admin protection
- **Database-Backed Key Management** with asymmetric signing and multi-key JWKS support

### Authentication & Security
- Browser-based login flow with secure session management
- TOTP MFA challenge for enhanced security
- Encrypted-at-rest secrets using Fernet
- Database-backed asymmetric token signing (RS256/ES256)
- Key rotation with configurable policies
- Comprehensive audit trails for all security events

### Authorization & Consent
- Enforced consent screens before authorization code issuance
- Persistent user consent with scope validation
- Consent grant/deny flows with proper redirects
- Repeat login with existing consent bypass

### Token Management
- JWT-based access and ID tokens with configurable TTL
- Server-side refresh token storage with rotation
- Replay protection and automatic cleanup
- Multi-key JWKS endpoint for token verification

### Admin Interface
- Cookie-based admin authentication separate from end-user sessions
- Bootstrap admin seeding with environment configuration
- Protected provider management endpoints (CRUD operations)
- Admin-only audit log access with filtering and search

### Database & Persistence
- SQLite for development, PostgreSQL for production
- Yoyo-based database migrations with backend-specific SQL
- Clean architecture with repository pattern
- Proper connection handling and resource management

### Web Interface
- FastAPI-based HTTP routing with Jinja2 templates
- Branded dark-theme auth screens (login, MFA, consent)
- Proper cookie handling with security configurations
- Responsive design with modern CSS

### Configuration & Deployment
- Environment-driven configuration with sensible defaults
- Comprehensive documentation and API reference
- Test suite covering core authentication flows

### API Endpoints

**Public OIDC Endpoints:**
- `/.well-known/openid-configuration` - OIDC discovery
- `/oidc/jwks` - JSON Web Key Set
- `/oidc/authorize` - Authorization endpoint
- `/oidc/token` - Token endpoint
- `/oidc/logout` - Logout endpoint
- `/oidc/userinfo` - User information endpoint
- `/oidc/login` - Login form
- `/oidc/mfa/totp` - MFA challenge
- `/oidc/consent/grant` - Consent grant
- `/oidc/consent/deny` - Consent denial
- `/oidc/upstream/start` - Upstream federation start
- `/oidc/upstream/callback/{provider_id}` - Upstream callback

**Admin Endpoints:**
- `/admin/login` - Admin authentication
- `/admin/logout` - Admin logout
- `/admin/providers` - Provider management
- `/oidc/audit/logs` - Audit log search
- `/oidc/audit/logs/count` - Audit log counting

**Development Endpoints:**
- `/dev/users` - User bootstrap
- `/dev/clients` - Client bootstrap
- `/dev/providers` - Provider bootstrap
- `/dev/mfa/totp/enroll` - MFA enrollment

This release establishes HEXALGON SSO as a production-ready OIDC broker with modern security features, comprehensive audit capabilities, and flexible deployment options.
