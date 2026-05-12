import asyncio

from app.adapters.web.fastapi.dependencies import close_runtime, get_admin_user_repo
from app.scripts.seed_admin import seed_admin


def test_admin_seed_is_idempotent():
    username = "seeded-admin"

    created = asyncio.run(
        seed_admin(
            username=username,
            password="seed-pass",
            permissions=["manage_providers", "view_audit_logs"],
        )
    )
    assert created is True

    admin_user = asyncio.run(get_admin_user_repo().get_by_username(username))
    assert admin_user is not None
    assert admin_user.permissions == ["manage_providers", "view_audit_logs"]

    created_again = asyncio.run(
        seed_admin(
            username=username,
            password="another-pass",
            permissions=["manage_providers"],
        )
    )
    assert created_again is False

    asyncio.run(close_runtime())
