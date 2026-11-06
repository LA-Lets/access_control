from collections.abc import Awaitable, Callable, Sequence
from uuid import UUID

from fastapi import Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.model import Permission, Role, RolePermission, Service, UserRole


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


async def get_current_user() -> CurrentUser:
    """Fail closed until the deployment supplies Auth's verified identity dependency."""
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authenticated user dependency is not configured",
    )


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
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authenticated user")
        if not await check_permissions(session, user_id, permissions, condition):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
        return current_user

    return dependency


__all__ = [
    "check_permission",
    "check_permissions",
    "get_current_user",
    "get_role_permissions",
    "require_permission",
]
