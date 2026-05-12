from typing import Any, Mapping
import uuid
from datetime import datetime, timezone, timedelta

from app.domain.ports.key_rotator import KeyRotatorPort


class SynchronousKeyRotator(KeyRotatorPort):
    """Immediate synchronous key rotation implementation."""
    
    def __init__(self, user_repo, auth_code_repo, token_signer, signing_key_repo, clock, session_repo, refresh_token_repo):
        self.user_repo = user_repo
        self.auth_code_repo = auth_code_repo
        self.token_signer = token_signer
        self.signing_key_repo = signing_key_repo
        self.clock = clock
        self.session_repo = session_repo
        self.refresh_token_repo = refresh_token_repo
    
    async def rotate(
        self,
        *,
        key_type: str,
        identifier: str,
        context: Mapping[str, Any] | None = None,
    ) -> bool:
        """Rotate a key/token immediately."""
        try:
            if key_type == "refresh_token":
                return await self._rotate_refresh_token(identifier, context)
            elif key_type == "jwks":
                return await self._rotate_jwks(identifier, context)
            elif key_type == "signing_key":
                return await self._rotate_signing_key(identifier, context)
            else:
                return False
        except Exception:
            return False
    
    async def _rotate_refresh_token(self, identifier: str, context: Mapping[str, Any] | None) -> bool:
        """Rotate refresh token for a user:client pair."""
        # Parse identifier: "user_id:client_id"
        try:
            user_id, client_id = identifier.split(":", 1)
        except ValueError:
            return False
        
        # Get existing active refresh tokens
        existing_tokens = await self.refresh_token_repo.get_active_by_user_client(user_id, client_id)
        
        # Revoke all existing refresh tokens
        revoked_count = await self.refresh_token_repo.revoke_by_user_client(user_id, client_id, "rotation")
        
        # If context contains new token info, create the new token
        if context and "new_refresh_token" in context:
            new_token = context["new_refresh_token"]
            await self.refresh_token_repo.create(new_token)
        
        return revoked_count > 0
    
    async def _rotate_jwks(self, identifier: str, context: Mapping[str, Any] | None) -> bool:
        """Rotate JWKS keys."""
        await self.token_signer.jwks()
        return True
    
    async def _rotate_signing_key(self, identifier: str, context: Mapping[str, Any] | None) -> bool:
        """Rotate token signing keys."""
        await self.signing_key_repo.demote_primary()
        await self.token_signer.jwks()
        await self.signing_key_repo.delete_expired(self.clock.now())
        return True
