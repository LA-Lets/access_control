from collections.abc import Awaitable, Callable, Sequence

from fastapi import Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.services.access import check_permissions

_declared_permissions: list[tuple[str, str | None]] = []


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
        user_id = getattr(user, "user_id", None)
        if user_id is None:
            user_id = getattr(user, "id", None)
        if user_id is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid authenticated user"
            )
        if not await check_permissions(session, user_id, requested, condition):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Forbidden")
        return user

    return dependency
