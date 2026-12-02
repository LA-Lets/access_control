from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from os_acm.core.config import settings
from os_acm.model import Permission, Role, RolePermission, UserRole
from os_acm.services.roles import assign_role, create_role

ADMIN_ROLE_NAME = "ACM Administrator"
ADMIN_PERMISSIONS = (
    "access_control.role.manage",
    "access_control.permission.manage",
    "access_control.service.manage",
    "access_control.user_role.manage",
)


async def bootstrap_administrator(
    session: AsyncSession,
    user_id: UUID | str | None = None,
) -> bool:
    """Assign the Administrator role to an explicit, verified Auth user_id."""
    resolved_user_id = UUID(str(user_id)) if user_id is not None else settings.bootstrap_admin_user_id
    if resolved_user_id is None:
        raise ValueError(
            "Bootstrap requires an explicit Auth user_id. Supply bootstrap_administrator(user_id=...) or settings.bootstrap_admin_user_id."
        )

    existing_assignment = await session.get(UserRole, resolved_user_id)
    if existing_assignment is not None and existing_assignment.role_id is not None:
        role = await session.get(Role, existing_assignment.role_id)
        if role is not None and role.name.lower() == ADMIN_ROLE_NAME.lower():
            return False

    role = await session.scalar(select(Role).where(Role.name.ilike(ADMIN_ROLE_NAME)))
    if role is None:
        role = await create_role(session, ADMIN_ROLE_NAME, "ACM bootstrap administrator")

    permissions = list(
        (
            await session.scalars(
                select(Permission).where(Permission.name.in_(ADMIN_PERMISSIONS))
            )
        ).all()
    )
    if len(permissions) != len(ADMIN_PERMISSIONS):
        raise LookupError("ACM administrator permissions are not registered")

    existing_permission_ids = set(
        (
            await session.scalars(
                select(RolePermission.permission_id).where(RolePermission.role_id == role.id)
            )
        ).all()
    )
    for permission in permissions:
        if permission.id not in existing_permission_ids:
            session.add(RolePermission(role_id=role.id, permission_id=permission.id))

    await assign_role(session, resolved_user_id, role.id)
    await session.flush()
    return True
