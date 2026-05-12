import argparse
import asyncio
import sys

from app.adapters.web.fastapi.dependencies import (
    close_runtime,
    get_admin_user_repo,
    get_database_audit_log,
    get_password_hasher,
    init_persistence,
)
from app.core.config import (
    ADMIN_BOOTSTRAP_PASSWORD,
    ADMIN_BOOTSTRAP_PERMISSIONS,
    ADMIN_BOOTSTRAP_USERNAME,
)


async def seed_admin(*, username: str, password: str, permissions: list[str]) -> bool:
    await init_persistence()

    admin_user_repo = get_admin_user_repo()
    existing = await admin_user_repo.get_by_username(username)
    if existing:
        return False

    admin_user = await admin_user_repo.create(
        username=username,
        password_hash=get_password_hasher().hash(password),
        permissions=permissions,
    )
    await get_database_audit_log().emit(
        "admin.seed.created",
        {
            "details": {
                "admin_user_id": admin_user.id,
                "username": admin_user.username,
                "permissions": admin_user.permissions,
            }
        },
    )
    return True


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Seed an admin user for HEXALGON SSO.")
    parser.add_argument("--username", default=ADMIN_BOOTSTRAP_USERNAME, help="Admin username.")
    parser.add_argument("--password", default=ADMIN_BOOTSTRAP_PASSWORD, help="Admin password.")
    parser.add_argument(
        "--permissions",
        default=",".join(ADMIN_BOOTSTRAP_PERMISSIONS),
        help="Comma-separated admin permissions.",
    )
    parser.add_argument(
        "--fail-if-exists",
        action="store_true",
        help="Exit with a non-zero code when the admin user already exists.",
    )
    return parser.parse_args()


async def _main() -> int:
    args = parse_args()
    username = args.username.strip()
    password = args.password
    permissions = [permission.strip() for permission in args.permissions.split(",") if permission.strip()]

    if not username:
        print("Missing admin username. Provide --username or set ADMIN_BOOTSTRAP_USERNAME.", file=sys.stderr)
        return 2
    if not password:
        print("Missing admin password. Provide --password or set ADMIN_BOOTSTRAP_PASSWORD.", file=sys.stderr)
        return 2
    if not permissions:
        print("At least one admin permission is required.", file=sys.stderr)
        return 2

    try:
        created = await seed_admin(username=username, password=password, permissions=permissions)
    finally:
        await close_runtime()

    if created:
        print(f"Seeded admin '{username}'.")
        return 0
    if args.fail_if_exists:
        print(f"Admin '{username}' already exists.", file=sys.stderr)
        return 1

    print(f"Admin '{username}' already exists. No changes made.")
    return 0


def main() -> None:
    raise SystemExit(asyncio.run(_main()))


if __name__ == "__main__":
    main()
