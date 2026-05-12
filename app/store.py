"""Legacy module retained for compatibility.

New code should use repository ports and adapters under `app/adapters/persistence/*`.
"""

from app.adapters.persistence.sqlite.db import get_conn, init_db  # noqa: F401
