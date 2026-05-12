import secrets
from datetime import timedelta

from app.domain.entities.admin_session import AdminSession
from app.domain.entities.admin_user import AdminUser
from app.domain.ports.admin_session_repository import AdminSessionRepositoryPort
from app.domain.ports.admin_user_repository import AdminUserRepositoryPort
from app.domain.ports.audit_log import AuditLogPort
from app.domain.ports.clock import ClockPort
from app.domain.ports.password_hasher import PasswordHasherPort


class AdminAuthService:
    def __init__(
        self,
        *,
        admin_user_repo: AdminUserRepositoryPort,
        admin_session_repo: AdminSessionRepositoryPort,
        password_hasher: PasswordHasherPort,
        clock: ClockPort,
        audit_log: AuditLogPort,
        session_ttl_seconds: int,
    ) -> None:
        self.admin_user_repo = admin_user_repo
        self.admin_session_repo = admin_session_repo
        self.password_hasher = password_hasher
        self.clock = clock
        self.audit_log = audit_log
        self.session_ttl_seconds = session_ttl_seconds

    async def ensure_bootstrap_admin(self, *, username: str, password: str, permissions: list[str]) -> None:
        if not username or not password:
            return
        existing = await self.admin_user_repo.get_by_username(username)
        if existing:
            return
        await self.admin_user_repo.create(
            username=username,
            password_hash=self.password_hasher.hash(password),
            permissions=permissions,
        )

    async def login(self, *, username: str, password: str) -> tuple[AdminUser, AdminSession]:
        admin_user = await self.admin_user_repo.get_by_username(username)
        if not admin_user or not self.password_hasher.verify(password, admin_user.password_hash):
            raise ValueError("Invalid admin credentials")

        now = self.clock.now()
        session = AdminSession(
            id=secrets.token_urlsafe(32),
            admin_user_id=admin_user.id,
            created_at=now,
            expires_at=now + timedelta(seconds=self.session_ttl_seconds),
        )
        await self.admin_session_repo.create(session)
        await self.audit_log.emit("admin.login.success", {"admin_user_id": admin_user.id, "username": admin_user.username})
        return admin_user, session

    async def logout(self, session_id: str) -> None:
        revoked = await self.admin_session_repo.revoke(session_id, self.clock.now())
        if revoked:
            await self.audit_log.emit("admin.logout", {"session_id": session_id})

    async def get_authenticated_admin(self, session_id: str | None) -> AdminUser | None:
        if not session_id:
            return None
        session = await self.admin_session_repo.get_by_id(session_id)
        if not session or not session.is_active(self.clock.now()):
            return None
        return await self.admin_user_repo.get_by_id(session.admin_user_id)
