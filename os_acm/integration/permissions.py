from collections.abc import Awaitable, Callable, Sequence
from uuid import UUID

from fastapi import Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from os_acm.core.database import get_db
from os_acm.services.access import check_permissions

_declared_permissions: list[tuple[str, str | None]] = []


def _canonical_user_id(user: object) -> UUID | None:
    for attribute in ("auth_user_id", "user_id", "id"):
        value = getattr(user, attribute, None)
        if isinstance(value, UUID):
            return value
        if isinstance(value, str):
            try:
                return UUID(value)
            except ValueError:
                continue
    return None


def add_permission(name: str, description: str | None = None) -> None:
    if any(existing == name for existing, _ in _declared_permissions):
        return
    _declared_permissions.append((name, description))


def declared_permissions() -> tuple[tuple[str, str | None], ...]:
    return tuple(_declared_permissions)


def require_permission(
    permissions: str | Sequence[str],
    *,
    condition: str = "ALL",
    current_user: Callable[..., Awaitable[object]],
) -> Callable[..., Awaitable[object]]:
    requested = [permissions] if isinstance(permissions, str) else list(permissions)

    async def dependency(
        user: object = Depends(current_user),
        session: AsyncSession = Depends(get_db),
    ) -> object:
        user_id = _canonical_user_id(user)
        if user_id is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authenticated user"
            )
        if not await check_permissions(session, user_id, requested, condition):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
        return user

    return dependency
