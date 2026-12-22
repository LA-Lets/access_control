from uuid import uuid4

import pytest
from sqlalchemy import select

from os_acm.model import Permission, Role, RolePermission, Service, UserRole
from os_acm.services import (
    assign_permission,
    assign_role,
    clone_role,
    create_role,
    delete_role,
    get_user_role,
    list_roles,
    list_role_permissions,
    remove_permission,
    remove_role,
    update_role,
)


async def _permission(session, name="orders.read"):
    service = Service(
        identifier="orders",
        name="Orders",
        permission_config_path="not-used.py",
    )
    session.add(service)
    await session.flush()
    permission = Permission(name=name, service_id=service.id)
    session.add(permission)
    await session.flush()
    return permission


@pytest.mark.asyncio
async def test_create_update_and_list_roles(session):
    role = await create_role(session, "  Operator  ", "Initial description")
    assert role.name == "Operator"
    assert role.description == "Initial description"
    assert [item.name for item in await list_roles(session)] == ["Operator"]

    updated = await update_role(
        session,
        role.id,
        name="Senior Operator",
        description=None,
    )
    assert updated.name == "Senior Operator"
    assert updated.description is None


@pytest.mark.asyncio
async def test_create_and_update_reject_duplicate_names_case_insensitively(session):
    await create_role(session, "Operator")
    role = await create_role(session, "Reviewer")

    with pytest.raises(ValueError, match="already exists"):
        await create_role(session, " operator ")
    with pytest.raises(ValueError, match="already exists"):
        await update_role(session, role.id, name="OPERATOR")


@pytest.mark.asyncio
@pytest.mark.parametrize("invalid_name", ["", "   "])
async def test_role_create_and_clone_reject_empty_names(session, invalid_name):
    source = await create_role(session, "Source")

    with pytest.raises(ValueError, match="cannot be empty"):
        await create_role(session, invalid_name)
    with pytest.raises(ValueError, match="cannot be empty"):
        await clone_role(session, source.id, invalid_name)


@pytest.mark.asyncio
async def test_update_rejects_empty_or_null_name(session):
    role = await create_role(session, "Operator")

    for invalid_name in ("", "   ", None):
        with pytest.raises(ValueError, match="cannot be empty"):
            await update_role(session, role.id, name=invalid_name)
    assert role.name == "Operator"


@pytest.mark.asyncio
async def test_role_operations_reject_missing_or_inactive_roles(session):
    missing_id = uuid4()
    with pytest.raises(LookupError, match="Active role not found"):
        await update_role(session, missing_id, description="missing")
    with pytest.raises(LookupError, match="Active role not found"):
        await clone_role(session, missing_id, "Copy")
    with pytest.raises(LookupError, match="Active role not found"):
        await delete_role(session, missing_id)

    role = await create_role(session, "Inactive")
    role.is_active = False
    await session.flush()
    with pytest.raises(LookupError, match="Active role not found"):
        await update_role(session, role.id, description="inactive")
    with pytest.raises(LookupError, match="Active role not found"):
        await clone_role(session, role.id, "Copy")
    assert role not in await list_roles(session)


@pytest.mark.asyncio
async def test_clone_copies_permissions_and_uses_supplied_description(session):
    source = await create_role(session, "Source", "Source description")
    permission = await _permission(session)
    await assign_permission(session, source.id, permission.id)

    clone = await clone_role(session, source.id, "Copy", "Copy description")
    assert clone.description == "Copy description"
    assert await session.get(RolePermission, (clone.id, permission.id)) is not None


@pytest.mark.asyncio
async def test_clone_duplicate_name_is_rejected(session):
    source = await create_role(session, "Source")
    await create_role(session, "Existing")

    with pytest.raises(ValueError, match="already exists"):
        await clone_role(session, source.id, " existing ")


@pytest.mark.asyncio
async def test_delete_is_soft_and_rejects_roles_assigned_to_users(session):
    role = await create_role(session, "Assigned")
    user_id = uuid4()
    await assign_role(session, user_id, role.id)

    with pytest.raises(ValueError, match="assigned to users"):
        await delete_role(session, role.id)

    await remove_role(session, user_id)
    await delete_role(session, role.id)
    assert role.is_active is False
    assert role.deleted_at is not None
    assert role not in await list_roles(session)
    assert role in await list_roles(session, include_inactive=True)


@pytest.mark.asyncio
async def test_permission_assignment_is_idempotent_and_removal_is_safe(session):
    role = await create_role(session, "Reader")
    permission = await _permission(session)

    await assign_permission(session, role.id, permission.id)
    await assign_permission(session, role.id, permission.id)
    assignments = list(
        (
            await session.scalars(
                select(RolePermission).where(RolePermission.role_id == role.id)
            )
        ).all()
    )
    assert len(assignments) == 1

    await remove_permission(session, role.id, permission.id)
    assert await session.get(RolePermission, (role.id, permission.id)) is None
    with pytest.raises(LookupError, match="Role permission assignment not found"):
        await remove_permission(session, role.id, permission.id)


@pytest.mark.asyncio
async def test_list_role_permissions_returns_assigned_permissions_by_name(session):
    role = await create_role(session, "Reader")
    first_permission = await _permission(session, "orders.write")
    second_permission = Permission(
        name="orders.read",
        service_id=first_permission.service_id,
    )
    session.add(second_permission)
    await session.flush()
    await assign_permission(session, role.id, first_permission.id)
    await assign_permission(session, role.id, second_permission.id)

    permissions = await list_role_permissions(session, role.id)

    assert [permission.name for permission in permissions] == [
        "orders.read",
        "orders.write",
    ]


@pytest.mark.asyncio
async def test_list_role_permissions_rejects_unknown_role(session):
    with pytest.raises(LookupError, match="Role not found"):
        await list_role_permissions(session, uuid4())


@pytest.mark.asyncio
async def test_permission_removal_rejects_missing_role_or_permission(session):
    role = await create_role(session, "Reader")
    permission = await _permission(session)

    with pytest.raises(LookupError, match="Active role not found"):
        await remove_permission(session, uuid4(), permission.id)
    with pytest.raises(LookupError, match="Permission not found"):
        await remove_permission(session, role.id, uuid4())


@pytest.mark.asyncio
async def test_permission_assignment_rejects_missing_or_inactive_records(session):
    role = await create_role(session, "Reader")
    with pytest.raises(LookupError, match="Permission not found"):
        await assign_permission(session, role.id, uuid4())

    permission = await _permission(session)
    permission.is_active = False
    await session.flush()
    with pytest.raises(LookupError, match="Permission not found"):
        await assign_permission(session, role.id, permission.id)

    role.is_active = False
    await session.flush()
    with pytest.raises(LookupError, match="Active role not found"):
        await assign_permission(session, role.id, permission.id)


@pytest.mark.asyncio
async def test_user_role_assignment_replaces_single_role_and_handles_unknown_user(session):
    first_role = await create_role(session, "First")
    second_role = await create_role(session, "Second")
    user_id = uuid4()

    assert await get_user_role(session, user_id) is None
    assignment = await assign_role(session, user_id, first_role.id)
    assert assignment.user_id == user_id
    assert (await get_user_role(session, user_id)).role_id == first_role.id

    await assign_role(session, user_id, second_role.id)
    assert (await get_user_role(session, user_id)).role_id == second_role.id
    assert await session.scalar(select(UserRole).where(UserRole.user_id == user_id)) is not None
    await remove_role(session, user_id)
    await remove_role(session, user_id)
    assert await get_user_role(session, user_id) is None


@pytest.mark.asyncio
async def test_user_role_assignment_rejects_missing_and_inactive_roles(session):
    user_id = uuid4()
    with pytest.raises(LookupError, match="Active role not found"):
        await assign_role(session, user_id, uuid4())

    role = await create_role(session, "Inactive")
    role.is_active = False
    await session.flush()
    with pytest.raises(LookupError, match="Active role not found"):
        await assign_role(session, user_id, role.id)


from os_acm.services.roles import (
    ADMIN_ROLE_NAME,
    ROLE_PERMISSION_ASSIGN_ANY_PERMISSION,
    ensure_can_change_account_status,
    ensure_can_grant_role,
)


@pytest.mark.asyncio
async def test_inactive_assigned_role_is_not_returned(session):
    role = await create_role(session, "Inactive")
    user_id = uuid4()
    await assign_role(session, user_id, role.id)
    role.is_active = False
    await session.flush()

    assert await get_user_role(session, user_id) is None


async def _setup_hierarchy_fixture(session):
    orders_service = Service(
        identifier="orders",
        name="Orders",
        permission_config_path="not-used.py",
    )
    acm_service = Service(
        identifier="access_control",
        name="Access Control",
        permission_config_path="not-used.py",
    )
    session.add_all([orders_service, acm_service])
    await session.flush()

    held_perm = Permission(name="orders.read", service_id=orders_service.id)
    unheld_perm = Permission(name="orders.delete", service_id=orders_service.id)
    assign_any_perm = Permission(
        name=ROLE_PERMISSION_ASSIGN_ANY_PERMISSION,
        service_id=acm_service.id,
    )
    session.add_all([held_perm, unheld_perm, assign_any_perm])
    await session.flush()

    return orders_service, acm_service, held_perm, unheld_perm, assign_any_perm


@pytest.mark.asyncio
async def test_assign_permission_with_actor_requires_holding_permission_or_assign_any(session):
    orders_service, _, held_perm, unheld_perm, assign_any_perm = (
        await _setup_hierarchy_fixture(session)
    )

    actor_role = await create_role(session, "Delegator")
    target_role = await create_role(session, "Target")
    await assign_permission(session, actor_role.id, held_perm.id)

    actor_id = uuid4()
    await assign_role(session, actor_id, actor_role.id)

    # Actor can assign a permission they already hold to a role they dominate
    await assign_permission(
        session, target_role.id, held_perm.id, actor_user_id=actor_id
    )
    assert await session.get(RolePermission, (target_role.id, held_perm.id)) is not None

    # Actor cannot modify their own assigned role
    with pytest.raises(PermissionError, match="own assigned role"):
        await assign_permission(
            session, actor_role.id, held_perm.id, actor_user_id=actor_id
        )

    # Actor cannot assign a permission they do not hold
    with pytest.raises(PermissionError, match="do not hold"):
        await assign_permission(
            session, target_role.id, unheld_perm.id, actor_user_id=actor_id
        )
    assert await session.get(RolePermission, (target_role.id, unheld_perm.id)) is None

    # If target_role holds unheld_perm, actor cannot even add held_perm to target_role
    await assign_permission(session, target_role.id, unheld_perm.id)
    other_held = Permission(name="orders.list", service_id=orders_service.id)
    session.add(other_held)
    await session.flush()
    await assign_permission(session, actor_role.id, other_held.id)
    with pytest.raises(PermissionError, match="containing permissions you do not hold"):
        await assign_permission(
            session, target_role.id, other_held.id, actor_user_id=actor_id
        )

    # Actor cannot assign a permission from an inactive service without assign_any
    orders_service.is_active = False
    await session.flush()
    other_role = await create_role(session, "Other")
    with pytest.raises(PermissionError, match="do not hold"):
        await assign_permission(
            session, other_role.id, held_perm.id, actor_user_id=actor_id
        )
    orders_service.is_active = True
    await session.flush()

    # Actor with no active role cannot assign
    with pytest.raises(PermissionError, match="no active role"):
        await assign_permission(
            session, other_role.id, held_perm.id, actor_user_id=uuid4()
        )

    # Granting assign_any allows assigning permissions on non-admin roles
    await assign_permission(session, actor_role.id, assign_any_perm.id)
    await assign_permission(
        session, other_role.id, unheld_perm.id, actor_user_id=actor_id
    )
    assert await session.get(RolePermission, (other_role.id, unheld_perm.id)) is not None

    # Even with assign_any on a non-admin role, actor cannot touch ACM Administrator
    admin_role = await create_role(session, ADMIN_ROLE_NAME)
    with pytest.raises(PermissionError, match="Only ACM Administrator"):
        await assign_permission(
            session, admin_role.id, held_perm.id, actor_user_id=actor_id
        )


@pytest.mark.asyncio
async def test_non_admin_cannot_modify_or_escalate_admin_or_higher_roles(session):
    orders_service, _, held_perm, unheld_perm, assign_any_perm = (
        await _setup_hierarchy_fixture(session)
    )

    admin_role = await create_role(session, ADMIN_ROLE_NAME)
    await assign_permission(session, admin_role.id, held_perm.id)
    await assign_permission(session, admin_role.id, unheld_perm.id)

    higher_role = await create_role(session, "Higher")
    await assign_permission(session, higher_role.id, held_perm.id)
    await assign_permission(session, higher_role.id, unheld_perm.id)

    dormant_role = await create_role(session, "Dormant")
    inactive_perm = Permission(
        name="orders.purge",
        service_id=orders_service.id,
        is_active=False,
    )
    session.add(inactive_perm)
    await session.flush()
    session.add(RolePermission(role_id=dormant_role.id, permission_id=inactive_perm.id))
    await session.flush()

    manager_role = await create_role(session, "Manager")
    await assign_permission(session, manager_role.id, held_perm.id)

    subordinate_role = await create_role(session, "Subordinate")
    await assign_permission(session, subordinate_role.id, held_perm.id)

    manager_id = uuid4()
    admin_user_id = uuid4()
    higher_user_id = uuid4()
    subordinate_user_id = uuid4()
    await assign_role(session, manager_id, manager_role.id)
    await assign_role(session, admin_user_id, admin_role.id)
    await assign_role(session, higher_user_id, higher_role.id)
    await assign_role(session, subordinate_user_id, subordinate_role.id)

    # Self-modification blocked across role and user-role operations
    with pytest.raises(PermissionError, match="own assigned role"):
        await remove_permission(
            session, manager_role.id, held_perm.id, actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="own assigned role"):
        await update_role(
            session, manager_role.id, description="hacked", actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="own assigned role"):
        await delete_role(session, manager_role.id, actor_user_id=manager_id)
    with pytest.raises(PermissionError, match="own role assignment"):
        await assign_role(
            session, manager_id, subordinate_role.id, actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="own role assignment"):
        await remove_role(session, manager_id, actor_user_id=manager_id)

    # Higher-privileged role (including dormant/inactive permissions) cannot be managed
    with pytest.raises(PermissionError, match="permissions you do not hold"):
        await remove_permission(
            session, higher_role.id, held_perm.id, actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="permissions you do not hold"):
        await update_role(
            session, higher_role.id, description="changed", actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="permissions you do not hold"):
        await clone_role(
            session, higher_role.id, "Higher Copy", actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="permissions you do not hold"):
        await clone_role(
            session, dormant_role.id, "Dormant Copy", actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="permissions you do not hold"):
        await delete_role(session, higher_role.id, actor_user_id=manager_id)
    with pytest.raises(PermissionError, match="permissions you do not hold"):
        await assign_role(
            session, subordinate_user_id, higher_role.id, actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="permissions you do not hold"):
        await assign_role(
            session, higher_user_id, subordinate_role.id, actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="permissions you do not hold"):
        await remove_role(session, higher_user_id, actor_user_id=manager_id)

    # Non-admin cannot rename a role to ACM Administrator
    with pytest.raises(PermissionError, match="rename a role to ACM Administrator"):
        await update_role(
            session, subordinate_role.id, name=ADMIN_ROLE_NAME, actor_user_id=manager_id
        )

    # Even with assign_any on a non-admin role, ACM Administrator and its users are protected
    await assign_permission(session, manager_role.id, assign_any_perm.id)
    with pytest.raises(PermissionError, match="Only ACM Administrator"):
        await remove_permission(
            session, admin_role.id, held_perm.id, actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="Only ACM Administrator"):
        await update_role(
            session, admin_role.id, description="tampered", actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="Only ACM Administrator"):
        await clone_role(
            session, admin_role.id, "Admin Copy", actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="Only ACM Administrator"):
        await delete_role(session, admin_role.id, actor_user_id=manager_id)
    with pytest.raises(PermissionError, match="Only ACM Administrator"):
        await assign_role(
            session, subordinate_user_id, admin_role.id, actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="Only ACM Administrator"):
        await assign_role(
            session, admin_user_id, subordinate_role.id, actor_user_id=manager_id
        )
    with pytest.raises(PermissionError, match="Only ACM Administrator"):
        await remove_role(session, admin_user_id, actor_user_id=manager_id)

    # Manager with assign_any CAN manage non-admin higher roles
    await assign_role(session, subordinate_user_id, higher_role.id, actor_user_id=manager_id)
    assert (await get_user_role(session, subordinate_user_id)).role_id == higher_role.id

    # Manager without assign_any can manage a subordinate role within their permission subset
    await remove_permission(session, manager_role.id, assign_any_perm.id)
    await remove_permission(
        session, subordinate_role.id, held_perm.id, actor_user_id=manager_id
    )
    await update_role(
        session, subordinate_role.id, description="Updated", actor_user_id=manager_id
    )
    cloned = await clone_role(
        session, subordinate_role.id, "Subordinate Copy", actor_user_id=manager_id
    )
    await delete_role(session, cloned.id, actor_user_id=manager_id)


@pytest.mark.asyncio
async def test_admin_can_manage_admin_role_permissions_except_rename_delete_and_self_user_role(
    session,
):
    _, _, held_perm, unheld_perm, _ = await _setup_hierarchy_fixture(session)

    admin_role = await create_role(session, ADMIN_ROLE_NAME)
    await assign_permission(session, admin_role.id, held_perm.id)
    other_role = await create_role(session, "Operator")

    first_admin_id = uuid4()
    second_admin_id = uuid4()
    target_user_id = uuid4()
    await assign_role(session, first_admin_id, admin_role.id)
    await assign_role(session, second_admin_id, admin_role.id)

    # Admin CAN assign/remove permissions and update description on ACM Administrator
    await assign_permission(
        session, admin_role.id, unheld_perm.id, actor_user_id=first_admin_id
    )
    assert await session.get(RolePermission, (admin_role.id, unheld_perm.id)) is not None
    await remove_permission(
        session, admin_role.id, unheld_perm.id, actor_user_id=first_admin_id
    )
    assert await session.get(RolePermission, (admin_role.id, unheld_perm.id)) is None
    updated = await update_role(
        session,
        admin_role.id,
        description="Primary admin role",
        actor_user_id=first_admin_id,
    )
    assert updated.description == "Primary admin role"

    # Admin still cannot modify their own user-role assignment, rename, or delete ACM Administrator
    with pytest.raises(PermissionError, match="own role assignment"):
        await remove_role(session, first_admin_id, actor_user_id=first_admin_id)
    with pytest.raises(PermissionError, match="Cannot delete the ACM Administrator role"):
        await delete_role(session, admin_role.id, actor_user_id=first_admin_id)
    with pytest.raises(PermissionError, match="Cannot rename the ACM Administrator role"):
        await update_role(
            session, admin_role.id, name="Renamed", actor_user_id=first_admin_id
        )

    # Nobody can clone ACM Administrator: a copy would lose the name-based safeguards
    with pytest.raises(PermissionError, match="cannot be cloned"):
        await clone_role(
            session, admin_role.id, "Delegated Admin", actor_user_id=first_admin_id
        )

    # Admin CAN manage other roles and assign/remove other users

    await assign_role(session, target_user_id, admin_role.id, actor_user_id=first_admin_id)
    assert (await get_user_role(session, target_user_id)).role_id == admin_role.id
    await assign_role(session, second_admin_id, other_role.id, actor_user_id=first_admin_id)
    assert (await get_user_role(session, second_admin_id)).role_id == other_role.id
    await remove_role(session, target_user_id, actor_user_id=first_admin_id)
    assert await get_user_role(session, target_user_id) is None

    await assign_permission(
        session, other_role.id, unheld_perm.id, actor_user_id=first_admin_id
    )
    assert await session.get(RolePermission, (other_role.id, unheld_perm.id)) is not None


async def _user_with_role(session, name, level=0, permissions=()):
    role = await create_role(session, name, level=level)
    for permission in permissions:
        await assign_permission(session, role.id, permission.id)
    user_id = uuid4()
    await assign_role(session, user_id, role.id)
    return user_id, role


@pytest.mark.asyncio
async def test_role_creation_is_limited_to_the_actors_authority(session):
    manager_id, _ = await _user_with_role(session, "Manager", level=10)
    admin_id, _ = await _user_with_role(session, ADMIN_ROLE_NAME)

    for reserved in (ADMIN_ROLE_NAME, "acm  administrator", "ACM\u00a0Administrator"):
        for actor in (manager_id, admin_id):
            with pytest.raises(PermissionError, match="reserved"):
                await create_role(session, reserved, actor_user_id=actor)
    with pytest.raises(PermissionError, match="level above your own"):
        await create_role(session, "Too senior", level=11, actor_user_id=manager_id)
    with pytest.raises(PermissionError, match="no active role"):
        await create_role(session, "Anything", actor_user_id=uuid4())

    junior = await create_role(session, "Junior", level=10, actor_user_id=manager_id)
    with pytest.raises(PermissionError, match="level above your own"):
        await update_role(session, junior.id, level=20, actor_user_id=manager_id)
    assert (await create_role(session, "Director", level=20, actor_user_id=admin_id)).level == 20


@pytest.mark.asyncio
async def test_lower_level_actor_cannot_manage_higher_level_roles_even_with_assign_any(session):
    *_, assign_any = await _setup_hierarchy_fixture(session)
    manager_id, _ = await _user_with_role(session, "Manager", 10, [assign_any])
    _, director = await _user_with_role(session, "Director", 20)

    for attempt in (
        assign_role(session, uuid4(), director.id, actor_user_id=manager_id),
        clone_role(session, director.id, "Copy", actor_user_id=manager_id),
        update_role(session, director.id, level=0, actor_user_id=manager_id),
        ensure_can_grant_role(session, manager_id, director.id),
    ):
        with pytest.raises(PermissionError, match="above your own level"):
            await attempt


@pytest.mark.asyncio
async def test_account_status_changes_require_seniority(session):
    _, _, held, unheld, _ = await _setup_hierarchy_fixture(session)
    admin_id, _ = await _user_with_role(session, ADMIN_ROLE_NAME)
    hr_id, _ = await _user_with_role(session, "HR", 10, [held])
    peer_id, _ = await _user_with_role(session, "Peer", 10, [unheld])
    junior_id, _ = await _user_with_role(session, "Junior", 0, [unheld])
    director_id, _ = await _user_with_role(session, "Director", 20)

    async def allowed(actor, target):
        try:
            await ensure_can_change_account_status(session, actor, target)
        except PermissionError:
            return False
        return True

    assert await allowed(hr_id, junior_id)
    assert await allowed(hr_id, uuid4())
    assert await allowed(admin_id, director_id)
    assert not await allowed(hr_id, admin_id)
    assert not await allowed(hr_id, director_id)
    assert not await allowed(hr_id, peer_id)
    assert not await allowed(hr_id, hr_id)
