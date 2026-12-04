from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from os_acm.model import Permission, Role, RolePermission, UserRole
from os_acm.services.access import check_permissions

ROLE_PERMISSION_ASSIGN_ANY_PERMISSION = "access_control.role.permission.assign_any"
_UNSET = object()


async def _get_active_role(session: AsyncSession, role_id: UUID) -> Role:
    role = await session.get(Role, role_id)
    if role is None or not role.is_active:
        raise LookupError("Active role not found")
    return role


async def create_role(
    session: AsyncSession,
    name: str,
    description: str | None = None,
) -> Role:
    normalized = name.strip()
    if not normalized:
        raise ValueError("Role name cannot be empty")
    duplicate = await session.scalar(select(Role).where(Role.name.ilike(normalized)))
    if duplicate is not None:
        raise ValueError("Role name already exists")
    role = Role(name=normalized, description=description)
    session.add(role)
    await session.flush()
    return role


async def update_role(
    session: AsyncSession,
    role_id: UUID,
    *,
    name: str | None | object = _UNSET,
    description: str | None | object = _UNSET,
) -> Role:
    role = await _get_active_role(session, role_id)
    if name is not _UNSET:
        if name is None:
            raise ValueError("Role name cannot be empty")
        normalized_name = name.strip()
        if not normalized_name:
            raise ValueError("Role name cannot be empty")
        if normalized_name.lower() != role.name.lower():
            if await session.scalar(select(Role).where(Role.name.ilike(normalized_name))):
                raise ValueError("Role name already exists")
            role.name = normalized_name
    if description is not _UNSET:
        role.description = description
    await session.flush()
    return role


async def clone_role(
    session: AsyncSession,
    role_id: UUID,
    name: str,
    description: str | None = None,
) -> Role:
    source = await _get_active_role(session, role_id)
    normalized = name.strip()
    if not normalized:
        raise ValueError("Role name cannot be empty")
    if await session.scalar(select(Role).where(Role.name.ilike(normalized))):
        raise ValueError("Role name already exists")
    clone = source.clone(normalized, description)
    session.add(clone)
    await session.flush()
    permission_ids = await session.scalars(
        select(RolePermission.permission_id).where(RolePermission.role_id == source.id)
    )
    for permission_id in permission_ids:
        session.add(RolePermission(role_id=clone.id, permission_id=permission_id))
    await session.flush()
    return clone


async def delete_role(
    session: AsyncSession,
    role_id: UUID,
) -> None:
    role = await _get_active_role(session, role_id)
    if await session.scalar(select(UserRole.user_id).where(UserRole.role_id == role_id).limit(1)):
        raise ValueError("Cannot delete a role assigned to users")
    role.is_active = False
    role.deleted_at = datetime.now(timezone.utc)
    await session.flush()


async def list_roles(session: AsyncSession, *, include_inactive: bool = False) -> list[Role]:
    statement = select(Role).order_by(Role.name)
    if not include_inactive:
        statement = statement.where(Role.is_active.is_(True))
    return list((await session.scalars(statement)).all())


async def list_role_permissions(
    session: AsyncSession,
    role_id: UUID,
) -> list[Permission]:
    if await session.get(Role, role_id) is None:
        raise LookupError("Role not found")
    return list(
        (
            await session.scalars(
                select(Permission)
                .join(RolePermission, RolePermission.permission_id == Permission.id)
                .where(RolePermission.role_id == role_id)
                .order_by(Permission.name)
            )
        ).all()
    )


async def assign_permission(
    session: AsyncSession,
    role_id: UUID,
    permission_id: UUID,
    *,
    actor_user_id: UUID | None = None,
) -> None:
    await _get_active_role(session, role_id)
    permission = await session.get(Permission, permission_id)
    if permission is None or not permission.is_active:
        raise LookupError("Permission not found")
    if actor_user_id is not None:
        can_assign = await check_permissions(
            session,
            actor_user_id,
            [permission.name, ROLE_PERMISSION_ASSIGN_ANY_PERMISSION],
            "ANY",
        )
        if not can_assign:
            raise PermissionError("Cannot assign a permission you do not hold")
    if await session.get(RolePermission, (role_id, permission_id)) is None:
        session.add(RolePermission(role_id=role_id, permission_id=permission_id))
        await session.flush()


async def remove_permission(
    session: AsyncSession,
    role_id: UUID,
    permission_id: UUID,
) -> None:
    await _get_active_role(session, role_id)
    if await session.get(Permission, permission_id) is None:
        raise LookupError("Permission not found")
    assignment = await session.get(RolePermission, (role_id, permission_id))
    if assignment is None:
        raise LookupError("Role permission assignment not found")
    await session.execute(
        delete(RolePermission).where(
            RolePermission.role_id == role_id, RolePermission.permission_id == permission_id
        )
    )
    await session.flush()


async def assign_role(
    session: AsyncSession,
    user_id: UUID,
    role_id: UUID,
) -> UserRole:
    await _get_active_role(session, role_id)
    assignment = await session.get(UserRole, user_id)
    if assignment is None:
        assignment = UserRole(user_id=user_id, role_id=role_id)
        session.add(assignment)
    else:
        assignment.role_id = role_id
    await session.flush()
    return assignment


async def remove_role(
    session: AsyncSession,
    user_id: UUID,
) -> None:
    await session.execute(delete(UserRole).where(UserRole.user_id == user_id))
    await session.flush()


async def get_user_role(session: AsyncSession, user_id: UUID) -> UserRole | None:
    return await session.scalar(
        select(UserRole)
        .join(Role, Role.id == UserRole.role_id)
        .where(UserRole.user_id == user_id, Role.is_active.is_(True))
    )


async def list_role_users(session: AsyncSession, role_id: UUID) -> list[UserRole]:
    await _get_active_role(session, role_id)
    return list(
        (
            await session.scalars(
                select(UserRole).where(UserRole.role_id == role_id).order_by(UserRole.assigned_at)
            )
        ).all()
    )
