from collections.abc import Awaitable, Callable, Sequence
from uuid import UUID

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from os_acm.core.database import get_db
from os_acm.model import Permission, Role, RolePermission, Service, UserRole

bearer_scheme = HTTPBearer(auto_error=False)


async def get_role_permissions(session: AsyncSession, role: Role | UUID) -> set[str]:
    """Return direct permission names for an active role."""
    current = role if isinstance(role, Role) else await session.get(Role, role)
    if current is None or not current.is_active:
        return set()
    names = await session.scalars(
        select(Permission.name)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .join(Service, Service.id == Permission.service_id)
        .where(
            RolePermission.role_id == current.id,
            Permission.is_active.is_(True),
            Service.is_active.is_(True),
        )
    )
    return set(names.all())


async def get_user_role_level(session: AsyncSession, user_id: UUID) -> int:
    """Return the hierarchy level of the user's active role (0 if none)."""
    level = await session.scalar(
        select(Role.level)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == user_id, Role.is_active.is_(True))
    )
    return int(level) if level is not None else 0


async def get_my_role_summary(session: AsyncSession, user_id: UUID) -> dict[str, object]:
    """Return the authenticated user's active role and active permission names."""
    role = await session.scalar(
        select(Role)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == user_id, Role.is_active.is_(True))
    )
    if role is None:
        return {
            "role_id": None,
            "role_name": None,
            "level": 0,
            "permissions": [],
        }
    permissions = await get_role_permissions(session, role)
    return {
        "role_id": role.id,
        "role_name": role.name,
        "level": int(role.level),
        "permissions": sorted(permissions),
    }


async def check_permission(
    session: AsyncSession, user_id_or_role: UUID | Role, permission: str
) -> bool:
    """Check a permission for a user ID or a loaded Role object."""
    if isinstance(user_id_or_role, Role):
        role = user_id_or_role
    else:
        role = await session.scalar(
            select(Role)
            .join(UserRole, UserRole.role_id == Role.id)
            .where(UserRole.user_id == user_id_or_role, Role.is_active.is_(True))
        )
    return role is not None and permission in await get_role_permissions(session, role)


async def check_permissions(
    session: AsyncSession,
    user_id: UUID,
    permissions: Sequence[str],
    condition: str = "ALL",
) -> bool:
    if condition not in {"ANY", "ALL"} or not permissions:
        return False
    role = await session.scalar(
        select(Role)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == user_id, Role.is_active.is_(True))
    )
    if role is None:
        return False
    granted = await get_role_permissions(session, role)
    checks = [permission in granted for permission in permissions]
    return any(checks) if condition == "ANY" else all(checks)


class CurrentUser:
    def __init__(self, user_id: UUID):
        self.id = user_id
        self.user_id = user_id


class _InvalidAuthToken(Exception):
    pass


def _auth_service_and_session_factory():
    from os_auth.core.database import SessionLocal
    from os_auth.services.auth_services import AuthService

    return AuthService(), SessionLocal


def _get_auth_identity(user_id: UUID):
    auth_service, session_factory = _auth_service_and_session_factory()
    with session_factory() as session:
        return auth_service.get_identity(session, user_id)


def _resolve_verified_user_id(token: str) -> UUID:
    auth_service, session_factory = _auth_service_and_session_factory()
    try:
        claims = auth_service.verify_access_token(token)
    except jwt.PyJWTError as error:
        raise _InvalidAuthToken from error

    try:
        user_id = UUID(claims["sub"])
    except (KeyError, TypeError, ValueError) as error:
        raise _InvalidAuthToken from error

    with session_factory() as session:
        identity = auth_service.get_identity(session, user_id)
        session_active = auth_service.is_session_active(session, claims)

    if (
        not session_active
        or identity is None
        or identity.user_id != user_id
        or not identity.is_active
        or not identity.is_verified
    ):
        raise _InvalidAuthToken
    return identity.user_id


async def require_active_auth_identity(user_id: UUID) -> UUID:
    """Return an existing active Auth identity UUID or raise 404."""
    identity = await run_in_threadpool(_get_auth_identity, user_id)
    if identity is None or identity.user_id != user_id or not identity.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active Auth identity not found",
        )
    return identity.user_id


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> CurrentUser:
    """Resolve a bearer token to an active, verified Auth identity."""
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
        )

    try:
        user_id = await run_in_threadpool(
            _resolve_verified_user_id,
            credentials.credentials,
        )
    except _InvalidAuthToken:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
        ) from None
    return CurrentUser(user_id)


def require_permission(
    permission: str | Sequence[str], condition: str = "ALL"
) -> Callable[..., Awaitable[CurrentUser]]:
    """Create a reusable FastAPI dependency for a permission-protected endpoint."""

    async def dependency(
        current_user: CurrentUser = Depends(get_current_user),
        session: AsyncSession = Depends(get_db),
    ) -> CurrentUser:
        permissions = [permission] if isinstance(permission, str) else list(permission)
        user_id = getattr(current_user, "user_id", None)
        if user_id is None:
            user_id = getattr(current_user, "id", None)
        if user_id is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authenticated user"
            )
        if not await check_permissions(session, user_id, permissions, condition):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
        return current_user

    return dependency


__all__ = [
    "check_permission",
    "check_permissions",
    "get_current_user",
    "get_role_permissions",
    "require_active_auth_identity",
    "require_permission",
]
