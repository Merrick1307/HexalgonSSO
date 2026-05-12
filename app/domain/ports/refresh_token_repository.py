from typing import Protocol

from app.domain.entities.refresh_token import RefreshToken


class RefreshTokenRepositoryPort(Protocol):
    """Repository for managing refresh tokens."""
    
    async def create(self, refresh_token: RefreshToken) -> RefreshToken:
        """Create a new refresh token."""
        ...
    
    async def get_by_id(self, token_id: str) -> RefreshToken | None:
        """Get refresh token by ID."""
        ...
    
    async def get_active_by_user_client(self, user_id: str, client_id: str) -> list[RefreshToken]:
        """Get all active refresh tokens for a user-client pair."""
        ...
    
    async def revoke(self, token_id: str, reason: str) -> bool:
        """Revoke a refresh token."""
        ...
    
    async def revoke_by_user_client(self, user_id: str, client_id: str, reason: str) -> int:
        """Revoke all refresh tokens for a user-client pair."""
        ...
    
    async def revoke_expired(self) -> int:
        """Revoke all expired refresh tokens."""
        ...
