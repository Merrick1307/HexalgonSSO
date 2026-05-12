from typing import Protocol

from app.domain.entities.user_consent import UserConsent


class UserConsentRepositoryPort(Protocol):
    """Repository for managing user consents."""
    
    async def create(self, consent: UserConsent) -> UserConsent:
        """Create a new user consent."""
        ...
    
    async def get_active_by_user_client(self, user_id: str, client_id: str) -> UserConsent | None:
        """Get active consent for a user-client pair."""
        ...
    
    async def get_by_user(self, user_id: str) -> list[UserConsent]:
        """Get all consents for a user."""
        ...
    
    async def revoke(self, consent_id: str) -> bool:
        """Revoke a specific consent."""
        ...
    
    async def revoke_by_user_client(self, user_id: str, client_id: str) -> bool:
        """Revoke consent for a user-client pair."""
        ...
    
    async def update_scopes(self, consent_id: str, scopes: list[str]) -> bool:
        """Update scopes for an existing consent."""
        ...
