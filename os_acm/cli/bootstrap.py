import argparse
import asyncio
import sys
from getpass import getpass
from pathlib import Path
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import async_sessionmaker

from os_acm.core.config import settings
from os_acm.core.database import SessionFactory
from os_acm.model import Permission, Role, RolePermission, Service, UserRole
from os_acm.services import (
    bootstrap_administrator,
    load_permission_config,
    register_service,
    synchronize_permissions,
)
from os_acm.services.bootstrap import (
    ACM_SERVICE_IDENTIFIER,
    ADMIN_PERMISSIONS,
    ADMIN_ROLE_NAME,
)
from os_acm.services.services import set_service_active

ACM_SERVICE_NAME = "Access Control Module"
ACM_SERVICE_DESCRIPTION = "ACM internal permissions"
ADMIN_ROLE_DESCRIPTION = "ACM bootstrap administrator"
DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_EMAIL = "divyanjaykar@gmail.com"


class BootstrapRefused(RuntimeError):
    pass


def get_auth_identity(user_id: UUID):
    try:
        from os_auth.core.database import SessionLocal
        from os_auth.services.auth_services import AuthService
    except ImportError as error:
        raise BootstrapRefused(
            "The Auth package must be installed in this Python environment."
        ) from error

    with SessionLocal() as session:
        return AuthService().get_identity(session, user_id)


def create_default_admin_identity() -> UUID:
    try:
        from os_auth.core.database import SessionLocal
        from os_auth.models.users import User
        from os_auth.services.auth_services import AuthError, AuthService, auth_service
        from os_auth.services.otp_services import (
            EmailDeliveryError,
            issue_email_otp,
            verify_email_otp,
        )
    except ImportError as error:
        raise BootstrapRefused(
            "The Auth package must be installed in this Python environment."
        ) from error

    with SessionLocal() as session:
        if auth_service.get_user_by_email(session, DEFAULT_ADMIN_EMAIL) is not None:
            raise BootstrapRefused(
                f"An Auth account already exists for {DEFAULT_ADMIN_EMAIL}; "
                "use --user-id with that account's UUID after verifying it."
            )
        if session.query(User).filter(User.username == DEFAULT_ADMIN_USERNAME).first() is not None:
            raise BootstrapRefused(
                f"The Auth username {DEFAULT_ADMIN_USERNAME!r} is already in use; "
                "use --user-id with the intended verified account's UUID."
            )

    password = getpass("Set the initial Auth password (input hidden): ")
    if not 8 <= len(password) <= 128:
        raise BootstrapRefused("The initial password must be between 8 and 128 characters.")
    if password != getpass("Confirm the initial Auth password: "):
        raise BootstrapRefused("The password entries did not match.")

    with SessionLocal() as session:
        if auth_service.get_user_by_email(session, DEFAULT_ADMIN_EMAIL) is not None:
            raise BootstrapRefused(
                f"An Auth account already exists for {DEFAULT_ADMIN_EMAIL}; "
                "use --user-id with that account's UUID after verifying it."
            )
        if session.query(User).filter(User.username == DEFAULT_ADMIN_USERNAME).first() is not None:
            raise BootstrapRefused(
                f"The Auth username {DEFAULT_ADMIN_USERNAME!r} is already in use; "
                "use --user-id with the intended verified account's UUID."
            )
        try:
            identity = auth_service.register_user(
                session,
                DEFAULT_ADMIN_EMAIL,
                DEFAULT_ADMIN_USERNAME,
                password,
            )
        except AuthError as error:
            raise BootstrapRefused(f"Auth account creation failed: {error.message}") from error

        try:
            issue_email_otp(session, identity.user_id)
        except (EmailDeliveryError, HTTPException) as error:
            raise BootstrapRefused(
                "The Auth account was created but its verification email could not be sent. "
                "It remains unverified; retry verification using Auth's resend-OTP flow."
            ) from error

    code = getpass(f"Enter the six-digit verification code sent to {DEFAULT_ADMIN_EMAIL}: ")
    if len(code) != 6 or not code.isdigit():
        raise BootstrapRefused(
            "The Auth account remains unverified; retry with Auth's email verification flow."
        )

    with SessionLocal() as session:
        try:
            verify_email_otp(session, DEFAULT_ADMIN_EMAIL, code)
        except HTTPException as error:
            raise BootstrapRefused(
                "Email verification failed. The Auth account remains unverified."
            ) from error

    with SessionLocal() as session:
        verified_identity = AuthService().get_identity(session, identity.user_id)
    if (
        verified_identity is None
        or not verified_identity.is_active
        or not verified_identity.is_verified
    ):
        raise BootstrapRefused(
            "Auth did not confirm an active, verified identity; ACM permissions were not assigned."
        )
    return verified_identity.user_id


def _permission_configuration() -> tuple[Path, dict[str, str | None]]:
    permission_file = (
        Path(__file__).resolve().parents[1] / "integration" / "acm_permissions.py"
    ).resolve()
    trusted_root = Path(settings.permission_config_root).expanduser().resolve()
    if trusted_root not in permission_file.parents:
        raise BootstrapRefused("The ACM permission file is outside PERMISSION_CONFIG_ROOT.")

    try:
        declarations = load_permission_config(str(permission_file))
    except (OSError, SyntaxError, ValueError) as error:
        raise BootstrapRefused("The ACM permission file could not be parsed.") from error

    descriptions = dict(declarations)
    if len(declarations) != len(ADMIN_PERMISSIONS) or set(descriptions) != set(ADMIN_PERMISSIONS):
        raise BootstrapRefused(
            "The ACM permission file must declare exactly the ACM route permissions."
        )
    return permission_file, descriptions


def _require_verified_auth_identity(user_id: UUID) -> None:
    identity = get_auth_identity(user_id)
    if identity is None:
        raise BootstrapRefused("The Auth identity does not exist.")
    if identity.user_id != user_id:
        raise BootstrapRefused("The Auth identity UUID does not match the requested UUID.")
    if not identity.is_active:
        raise BootstrapRefused("The Auth identity must be active.")
    if not identity.is_verified:
        raise BootstrapRefused("The Auth identity must be verified.")


async def _load_state(session):
    services = list((await session.scalars(select(Service))).all())
    permissions = list((await session.scalars(select(Permission))).all())
    roles = list((await session.scalars(select(Role))).all())
    role_permissions = list((await session.scalars(select(RolePermission))).all())
    user_roles = list((await session.scalars(select(UserRole))).all())
    return services, permissions, roles, role_permissions, user_roles


def _is_empty(state) -> bool:
    return not any(state)


def _is_expected_completed_state(
    state,
    *,
    user_id: UUID,
    permission_file: Path,
    descriptions: dict[str, str | None],
) -> bool:
    services, permissions, roles, role_permissions, user_roles = state
    if (
        len(services) != 1
        or len(permissions) != len(ADMIN_PERMISSIONS)
        or len(roles) != 1
        or len(role_permissions) != len(ADMIN_PERMISSIONS)
        or len(user_roles) != 1
    ):
        return False

    service = services[0]
    if (
        service.identifier != ACM_SERVICE_IDENTIFIER
        or service.name != ACM_SERVICE_NAME
        or service.description != ACM_SERVICE_DESCRIPTION
        or service.permission_config_path != str(permission_file)
        or not service.is_active
        or service.deleted_at is not None
    ):
        return False

    permissions_by_name = {permission.name: permission for permission in permissions}
    if set(permissions_by_name) != set(ADMIN_PERMISSIONS):
        return False
    if any(
        permission.service_id != service.id
        or permission.description != descriptions[permission.name]
        or not permission.is_active
        for permission in permissions
    ):
        return False

    role = roles[0]
    if (
        role.name != ADMIN_ROLE_NAME
        or role.description != ADMIN_ROLE_DESCRIPTION
        or not role.is_active
        or role.deleted_at is not None
    ):
        return False

    expected_role_permissions = {(role.id, permission.id) for permission in permissions}
    if {
        (assignment.role_id, assignment.permission_id) for assignment in role_permissions
    } != expected_role_permissions:
        return False

    assignment = user_roles[0]
    return assignment.user_id == user_id and assignment.role_id == role.id


async def bootstrap_first_install(
    user_id: UUID,
    *,
    session_factory: async_sessionmaker = SessionFactory,
) -> bool:
    if not isinstance(user_id, UUID):
        raise BootstrapRefused("An explicit Auth UUID is required.")

    permission_file, descriptions = _permission_configuration()
    _require_verified_auth_identity(user_id)

    async with session_factory() as session:
        async with session.begin():
            if session.get_bind().dialect.name == "postgresql":
                await session.execute(
                    text(
                        "LOCK TABLE services, permissions, roles, "
                        "role_permissions, user_roles IN EXCLUSIVE MODE"
                    )
                )

            state = await _load_state(session)
            if _is_expected_completed_state(
                state,
                user_id=user_id,
                permission_file=permission_file,
                descriptions=descriptions,
            ):
                return False
            if not _is_empty(state):
                raise BootstrapRefused(
                    "ACM has partial, conflicting, or unexpected state; no changes were made."
                )

            service = await register_service(
                session,
                ACM_SERVICE_IDENTIFIER,
                ACM_SERVICE_NAME,
                str(permission_file),
                ACM_SERVICE_DESCRIPTION,
            )
            await synchronize_permissions(session, service)
            await bootstrap_administrator(session, user_id=user_id)

            completed_state = await _load_state(session)
            if not _is_expected_completed_state(
                completed_state,
                user_id=user_id,
                permission_file=permission_file,
                descriptions=descriptions,
            ):
                raise BootstrapRefused(
                    "The resulting ACM state did not match the expected bootstrap state."
                )

    return True


async def require_empty_acm_state(
    *,
    session_factory: async_sessionmaker = SessionFactory,
) -> None:
    async with session_factory() as session:
        if not _is_empty(await _load_state(session)):
            raise BootstrapRefused(
                "ACM has partial, conflicting, or existing state; "
                "no default Auth account was created."
            )


async def reactivate_acm_service(
    *,
    session_factory: async_sessionmaker = SessionFactory,
) -> bool:
    """Recover from an inactive ACM service, which disables every ACM permission.

    The API cannot do this because authorizing the request needs those permissions, so it
    is limited to operators with shell access to the server.
    """
    async with session_factory() as session:
        async with session.begin():
            service = await session.scalar(
                select(Service).where(Service.identifier == ACM_SERVICE_IDENTIFIER)
            )
            if service is None:
                raise BootstrapRefused("The ACM service is not registered; bootstrap it first.")
            if service.is_active:
                return False
            await set_service_active(session, service.id, True)
    return True


async def bootstrap_default_admin() -> bool:
    await require_empty_acm_state()
    user_id = create_default_admin_identity()
    print(f"Verified Auth identity UUID: {user_id}")
    return await bootstrap_first_install(user_id)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Perform the explicit, first-install ACM administrator bootstrap."
    )
    bootstrap_target = parser.add_mutually_exclusive_group(required=True)
    bootstrap_target.add_argument(
        "--user-id",
        type=UUID,
        help="UUID of an existing, active, verified Auth identity.",
    )
    bootstrap_target.add_argument(
        "--create-default-admin",
        action="store_true",
        help=(
            f"create {DEFAULT_ADMIN_USERNAME} at {DEFAULT_ADMIN_EMAIL}, verify it by email OTP, "
            "then assign ACM's Administrator role"
        ),
    )
    bootstrap_target.add_argument(
        "--reactivate-acm-service",
        action="store_true",
        help="recovery: turn the ACM service back on if it was deactivated",
    )
    args = parser.parse_args(argv)

    try:
        if args.reactivate_acm_service:
            reactivated = asyncio.run(reactivate_acm_service())
            print(
                "ACM service reactivated." if reactivated else "The ACM service is already active."
            )
            return 0
        if args.create_default_admin:
            initialized = asyncio.run(bootstrap_default_admin())
        else:
            initialized = asyncio.run(bootstrap_first_install(args.user_id))
    except BootstrapRefused as error:
        print(f"Bootstrap refused: {error}", file=sys.stderr)
        return 2
    except SQLAlchemyError:
        print(
            "A database operation failed. ACM changes were rolled back when applicable; "
            "check Auth before retrying because its separate database may "
            "already contain the account.",
            file=sys.stderr,
        )
        return 1

    if initialized:
        print("ACM first-install bootstrap completed.")
    else:
        print("ACM is already initialized for this Auth identity; no changes were made.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
