from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from os_acm.core.config import settings
from os_acm.model import Permission, Role, RolePermission, Service, UserRole
from os_acm.services.roles import (
    ROLE_PERMISSION_ASSIGN_ANY_PERMISSION,
    assign_role,
    create_role,
)

ACM_SERVICE_IDENTIFIER = "access_control"
ADMIN_ROLE_NAME = "ACM Administrator"
LEGACY_PERMISSION_MIGRATIONS = {
    "access_control.role.manage": (
        "access_control.role.create",
        "access_control.role.list",
        "access_control.role.update",
        "access_control.role.clone",
        "access_control.role.delete",
        "access_control.role.permission.assign",
        ROLE_PERMISSION_ASSIGN_ANY_PERMISSION,
        "access_control.role.permission.remove",
        "access_control.role.permissions.list",
    ),
    "access_control.permission.manage": (
        "access_control.permission.list",
        "access_control.permission.read",
        "access_control.permission.roles.list",
    ),
    "access_control.service.manage": (
        "access_control.service.create",
        "access_control.service.list",
        "access_control.service.read",
        "access_control.service.update",
        "access_control.service.active.update",
        "access_control.service.permissions.list",
        "access_control.service.permissions.synchronize",
    ),
    "access_control.user_role.manage": (
        "access_control.user_role.assign",
        "access_control.user_role.read",
        "access_control.user_role.remove",
        "access_control.role.users.list",
    ),
}
ADMIN_PERMISSIONS = (
    "access_control.role.create",
    "access_control.role.list",
    "access_control.role.update",
    "access_control.role.clone",
    "access_control.role.delete",
    "access_control.role.permission.assign",
    ROLE_PERMISSION_ASSIGN_ANY_PERMISSION,
    "access_control.role.permission.remove",
    "access_control.role.permissions.list",
    "access_control.permission.list",
    "access_control.permission.read",
    "access_control.permission.roles.list",
    "access_control.service.create",
    "access_control.service.list",
    "access_control.service.read",
    "access_control.service.update",
    "access_control.service.active.update",
    "access_control.service.permissions.list",
    "access_control.service.permissions.synchronize",
    "access_control.user_role.assign",
    "access_control.user_role.read",
    "access_control.user_role.remove",
    "access_control.role.users.list",
)


async def migrate_legacy_acm_permission_grants(
    session: AsyncSession,
    service: Service,
) -> None:
    """Expand legacy ACM area grants into their route-specific permissions."""
    legacy_permissions = list(
        (
            await session.scalars(
                select(Permission).where(
                    Permission.service_id == service.id,
                    Permission.name.in_(LEGACY_PERMISSION_MIGRATIONS),
                )
            )
        ).all()
    )
    if not legacy_permissions:
        return

    target_names = {
        target
        for legacy in legacy_permissions
        for target in LEGACY_PERMISSION_MIGRATIONS[legacy.name]
    }
    target_permissions = list(
        (
            await session.scalars(
                select(Permission).where(
                    Permission.service_id == service.id,
                    Permission.name.in_(target_names),
                    Permission.is_active.is_(True),
                )
            )
        ).all()
    )
    targets_by_name = {
        permission.name: permission for permission in target_permissions
    }
    if set(targets_by_name) != target_names:
        raise ValueError(
            "All route-specific ACM permissions must be synchronized before migrating grants."
        )

    legacy_ids = {permission.id for permission in legacy_permissions}
    legacy_by_id = {permission.id: permission for permission in legacy_permissions}
    legacy_names = {permission.name for permission in legacy_permissions}
    assignments = list(
        (
            await session.scalars(
                select(RolePermission).where(
                    RolePermission.permission_id.in_(legacy_ids)
                )
            )
        ).all()
    )
    if not assignments:
        return

    role_ids = {assignment.role_id for assignment in assignments}
    target_ids = {permission.id for permission in target_permissions}
    existing_assignments = set(
        (
            await session.execute(
                select(RolePermission.role_id, RolePermission.permission_id).where(
                    RolePermission.role_id.in_(role_ids),
                    RolePermission.permission_id.in_(target_ids),
                )
            )
        ).all()
    )
    permissions_by_legacy_name = {
        name: [targets_by_name[target] for target in targets]
        for name, targets in LEGACY_PERMISSION_MIGRATIONS.items()
        if name in legacy_names
    }
    for assignment in assignments:
        legacy = legacy_by_id[assignment.permission_id]
        for permission in permissions_by_legacy_name[legacy.name]:
            key = (assignment.role_id, permission.id)
            if key not in existing_assignments:
                session.add(
                    RolePermission(
                        role_id=assignment.role_id,
                        permission_id=permission.id,
                    )
                )
                existing_assignments.add(key)
        await session.delete(assignment)
    await session.flush()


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
