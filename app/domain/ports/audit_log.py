from typing import Any, Mapping, Protocol


class AuditLogPort(Protocol):
    async def emit(self, event_type: str, payload: Mapping[str, Any]) -> None: ...
