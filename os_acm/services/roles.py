import unicodedata
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from os_acm.model import Permission, Role, RolePermission, UserRole
from os_acm.services.access import get_role_permissions

ADMIN_ROLE_NAME = "ACM Administrator"
ADMIN_ROLE_LEVEL = 100
MAX_ROLE_LEVEL = 20
ROLE_PERMISSION_ASSIGN_ANY_PERMISSION = "access_control.role.permission.assign_any"
_UNSET = object()


def _normalize_role_name(name: str) -> str:
    normalized = " ".join(unicodedata.normalize("NFKC", name).split())
    if not normalized:
        raise ValueError("Role name cannot be empty")
    return normalized


def _is_reserved_name(name: str) -> bool:
    return _normalize_role_name(name).lower() == ADMIN_ROLE_NAME.lower()


def _is_admin_role(role: Role) -> bool:
    return _is_reserved_name(role.name)


async def _get_role_permission_names(session: AsyncSession, role_id: UUID) -> set[str]:
    names = await session.scalars(
        select(Permission.name)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .where(RolePermission.role_id == role_id)
    )
    return set(names.all())


async def _get_actor_context(
    session: AsyncSession, actor_user_id: UUID
) -> tuple[Role | None, set[str], bool, bool]:
    actor_role = await session.scalar(
        select(Role)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == actor_user_id, Role.is_active.is_(True))
    )
    if actor_role is None:
        return None, set(), False, False
    actor_permissions = await get_role_permissions(session, actor_role)
    actor_is_admin = _is_admin_role(actor_role)
    actor_has_assign_any = ROLE_PERMISSION_ASSIGN_ANY_PERMISSION in actor_permissions
    return actor_role, actor_permissions, actor_is_admin, actor_has_assign_any


async def _ensure_can_manage_role(
    session: AsyncSession,
    actor_user_id: UUID | None,
    target_role: Role,
    *,
    allow_self_role: bool = False,
    extra_permission_name: str | None = None,
) -> None:
    if actor_user_id is None:
        return
    actor_role, actor_permissions, actor_is_admin, actor_has_assign_any = await _get_actor_context(
        session, actor_user_id
    )
    if _is_admin_role(target_role):
        if not actor_is_admin:
            raise PermissionError("Only ACM Administrator can manage the ACM Administrator role")
        return
    if not allow_self_role and actor_role is not None and actor_role.id == target_role.id:
        raise PermissionError("Cannot modify your own assigned role")
    if actor_is_admin:
        return
    if actor_role is None:
        raise PermissionError("Caller has no active role")
    if target_role.level > actor_role.level:
        raise PermissionError("Cannot manage a role above your own level")
    if actor_has_assign_any:
        return
    target_permissions = await _get_role_permission_names(session, target_role.id)
    if not target_permissions.issubset(actor_permissions):
        raise PermissionError("Cannot manage a role containing permissions you do not hold")
    if extra_permission_name is not None and extra_permission_name not in actor_permissions:
        raise PermissionError("Cannot manage a permission you do not hold")


async def _ensure_can_manage_user_role(
    session: AsyncSession,
    actor_user_id: UUID | None,
    target_user_id: UUID,
    *,
    target_role: Role | None = None,
) -> None:
    if actor_user_id is None:
        return
    if target_user_id == actor_user_id:
        raise PermissionError("Cannot modify your own role assignment")
    existing_assignment = await get_user_role(session, target_user_id)
    if existing_assignment is not None:
        existing_role = await session.get(Role, existing_assignment.role_id)
        if existing_role is not None and existing_role.is_active:
            await _ensure_can_manage_role(
                session,
                actor_user_id,
                existing_role,
                allow_self_role=True,
            )
    if target_role is not None:
        await _ensure_can_manage_role(
            session,
            actor_user_id,
            target_role,
            allow_self_role=True,
        )


async def _ensure_can_grant_level(
    session: AsyncSession, actor_user_id: UUID | None, level: int
) -> None:
    if actor_user_id is None:
        return
    actor_role, _, actor_is_admin, _ = await _get_actor_context(session, actor_user_id)
    if actor_is_admin:
        return
    if actor_role is None:
        raise PermissionError("Caller has no active role")
    if level > actor_role.level:
        raise PermissionError("Cannot grant a role level above your own")


async def ensure_can_grant_role(
    session: AsyncSession, actor_user_id: UUID, role_id: UUID
) -> Role:
    """Check, before an account exists, that the actor may give someone this role."""
    role = await _get_active_role(session, role_id)
    await _ensure_can_manage_role(session, actor_user_id, role, allow_self_role=True)
    return role


async def ensure_can_change_account_status(
    session: AsyncSession, actor_user_id: UUID, target_user_id: UUID
) -> None:
    """Check that the actor is senior enough to disable or restore another account.

    Unlike granting a role this hands out no permissions, so a higher level is enough; at
    the same level the target must not hold permissions the actor lacks.
    """
    if actor_user_id == target_user_id:
        raise PermissionError("Cannot change your own account status")
    target_role = await session.scalar(
        select(Role)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == target_user_id)
    )
    if target_role is None:
        return
    actor_role, actor_permissions, actor_is_admin, actor_has_assign_any = await _get_actor_context(
        session, actor_user_id
    )
    if actor_is_admin:
        return
    if _is_admin_role(target_role):
        raise PermissionError("Only ACM Administrator can change an administrator's account")
    if actor_role is None or target_role.level > actor_role.level:
        raise PermissionError("Cannot change the account of someone above your level")
    if target_role.level == actor_role.level and not actor_has_assign_any:
        target_permissions = await _get_role_permission_names(session, target_role.id)
        if not target_permissions.issubset(actor_permissions):
            raise PermissionError("Cannot change the account of someone with more permissions")


async def _get_active_role(session: AsyncSession, role_id: UUID) -> Role:
    role = await session.get(Role, role_id)
    if role is None or not role.is_active:
        raise LookupError("Active role not found")
    return role


async def create_role(
    session: AsyncSession,
    name: str,
    description: str | None = None,
    level: int = 0,
    *,
    actor_user_id: UUID | None = None,
) -> Role:
    """Create a role. Without an actor (bootstrap only), the reserved name is allowed."""
    normalized = _normalize_role_name(name)
    if actor_user_id is not None and _is_reserved_name(normalized):
        raise PermissionError(f"{ADMIN_ROLE_NAME} is a reserved role name")
    await _ensure_can_grant_level(session, actor_user_id, level)
    duplicate = await session.scalar(select(Role).where(Role.name.ilike(normalized)))
    if duplicate is not None:
        raise ValueError("Role name already exists")
    if _is_reserved_name(normalized):
        resolved_level = ADMIN_ROLE_LEVEL
    else:
        if level < 0 or level > MAX_ROLE_LEVEL:
            raise ValueError(f"Role level must be between 0 and {MAX_ROLE_LEVEL}")
        resolved_level = level
    role = Role(name=normalized, description=description, level=resolved_level)
    session.add(role)
    await session.flush()
    return role


async def update_role(
    session: AsyncSession,
    role_id: UUID,
    *,
    name: str | None | object = _UNSET,
    description: str | None | object = _UNSET,
    level: int | None | object = _UNSET,
    actor_user_id: UUID | None = None,
) -> Role:
    role = await _get_active_role(session, role_id)
    await _ensure_can_manage_role(
        session,
        actor_user_id,
        role,
        allow_self_role=False,
    )
    if name is not _UNSET:
        if name is None:
            raise ValueError("Role name cannot be empty")
        normalized_name = _normalize_role_name(name)
        if actor_user_id is not None:
            if _is_admin_role(role) and normalized_name.lower() != role.name.lower():
                raise PermissionError("Cannot rename the ACM Administrator role")
            if not _is_admin_role(role) and _is_reserved_name(normalized_name):
                raise PermissionError("Cannot rename a role to ACM Administrator")
        if normalized_name.lower() != role.name.lower():
            if await session.scalar(select(Role).where(Role.name.ilike(normalized_name))):
                raise ValueError("Role name already exists")
            role.name = normalized_name
    if description is not _UNSET:
        role.description = description
    if level is not _UNSET and level is not None:
        if _is_admin_role(role):
            if level != ADMIN_ROLE_LEVEL:
                raise PermissionError(
                    f"{ADMIN_ROLE_NAME} level is fixed at {ADMIN_ROLE_LEVEL}"
                )
        else:
            if level < 0 or level > MAX_ROLE_LEVEL:
                raise ValueError(f"Role level must be between 0 and {MAX_ROLE_LEVEL}")
            await _ensure_can_grant_level(session, actor_user_id, level)
        role.level = level
    await session.flush()
    return role


async def clone_role(
    session: AsyncSession,
    role_id: UUID,
    name: str,
    description: str | None = None,
    *,
    actor_user_id: UUID | None = None,
) -> Role:
    source = await _get_active_role(session, role_id)
    await _ensure_can_manage_role(
        session,
        actor_user_id,
        source,
        allow_self_role=True,
    )
    if _is_admin_role(source):
        # A copy would keep the powers but not the safeguards tied to the role's name.
        raise PermissionError(f"The {ADMIN_ROLE_NAME} role cannot be cloned")
    normalized = _normalize_role_name(name)
    if actor_user_id is not None and _is_reserved_name(normalized):
        raise PermissionError(f"{ADMIN_ROLE_NAME} is a reserved role name")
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
    *,
    actor_user_id: UUID | None = None,
) -> None:
    role = await _get_active_role(session, role_id)
    await _ensure_can_manage_role(
        session,
        actor_user_id,
        role,
        allow_self_role=False,
    )
    if actor_user_id is not None and _is_admin_role(role):
        raise PermissionError("Cannot delete the ACM Administrator role")
    if await session.scalar(select(UserRole.user_id).where(UserRole.role_id == role_id).limit(1)):
        raise ValueError("Cannot delete a role assigned to users")
    role.is_active = False
    role.deleted_at = datetime.now(UTC)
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
    role = await _get_active_role(session, role_id)
    permission = await session.get(Permission, permission_id)
    if permission is None or not permission.is_active:
        raise LookupError("Permission not found")
    await _ensure_can_manage_role(
        session,
        actor_user_id,
        role,
        allow_self_role=False,
        extra_permission_name=permission.name,
    )
    if await session.get(RolePermission, (role_id, permission_id)) is None:
        session.add(RolePermission(role_id=role_id, permission_id=permission_id))
        await session.flush()


async def remove_permission(
    session: AsyncSession,
    role_id: UUID,
    permission_id: UUID,
    *,
    actor_user_id: UUID | None = None,
) -> None:
    role = await _get_active_role(session, role_id)
    permission = await session.get(Permission, permission_id)
    if permission is None:
        raise LookupError("Permission not found")
    await _ensure_can_manage_role(
        session,
        actor_user_id,
        role,
        allow_self_role=False,
        extra_permission_name=permission.name,
    )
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
    *,
    actor_user_id: UUID | None = None,
) -> UserRole:
    role = await _get_active_role(session, role_id)
    await _ensure_can_manage_user_role(
        session,
        actor_user_id,
        user_id,
        target_role=role,
    )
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
    *,
    actor_user_id: UUID | None = None,
) -> None:
    await _ensure_can_manage_user_role(session, actor_user_id, user_id)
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
