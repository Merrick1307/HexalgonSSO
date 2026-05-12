from typing import Any, Mapping, Protocol


class KeyRotatorPort(Protocol):
    """Generic port for rotating cryptographic keys and tokens."""
    
    async def rotate(
        self,
        *,
        key_type: str,
        identifier: str,
        context: Mapping[str, Any] | None = None,
    ) -> bool:
        """
        Rotate a key/token of the specified type.
        
        Args:
            key_type: Type of key (e.g., "refresh_token", "jwks", "signing_key")
            identifier: Unique identifier for the key/token
            context: Additional context for rotation logic
            
        Returns:
            True if rotation was successful, False otherwise
        """
        ...
