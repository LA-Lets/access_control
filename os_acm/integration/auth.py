from collections.abc import Awaitable, Callable
from typing import Protocol
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession

from os_acm.services.roles import assign_role, remove_role


class VerifiedIdentity(Protocol):
    id: UUID


class AuthIntegration(Protocol):
    get_current_user: Callable[..., Awaitable[VerifiedIdentity]]


async def assign_default_role(
    session: AsyncSession, user_id: UUID, default_role_id: UUID
) -> None:
    await assign_role(session, user_id, default_role_id)
    await session.flush()


async def notify_user_deleted(session: AsyncSession, user_id: UUID) -> None:
    await remove_role(session, user_id)
    await session.flush()
