from uuid import uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from os_acm.core.config import settings
from os_acm.model import Permission, Role, RolePermission, Service, UserRole
from os_acm.services import assign_role, bootstrap_administrator, create_role
from os_acm.services.services import register_service_with_status
from os_acm.services.bootstrap import (
    ADMIN_PERMISSIONS,
    ADMIN_ROLE_NAME,
    ACM_SERVICE_IDENTIFIER,
    LEGACY_PERMISSION_MIGRATIONS,
    migrate_legacy_acm_permission_grants,
)


@pytest.mark.asyncio
async def test_bootstrap_requires_explicit_user_and_does_not_use_default_role(
    session, monkeypatch
):
    from os_acm.core.config import settings

    monkeypatch.setattr(settings, "bootstrap_admin_user_id", None)
    monkeypatch.setattr(settings, "default_role_id", uuid4())

    with pytest.raises(ValueError, match="explicit Auth user_id"):
        await bootstrap_administrator(session)
    assert (await session.scalars(select(Role))).all() == []
    assert (await session.scalars(select(UserRole))).all() == []


@pytest.mark.asyncio
async def test_bootstrap_assigns_only_administrator_to_explicit_uuid(session, monkeypatch):
    from os_acm.core.config import settings

    monkeypatch.setattr(settings, "bootstrap_admin_user_id", None)
    service = Service(
        identifier="access_control",
        name="Access Control",
        permission_config_path="not-used.py",
    )
    session.add(service)
    await session.flush()
    permissions = [
        Permission(name=name, service_id=service.id)
        for name in ADMIN_PERMISSIONS
    ]
    session.add_all(permissions)
    await session.flush()
    user_id = uuid4()

    assert await bootstrap_administrator(session, user_id=str(user_id)) is True
    assignment = await session.get(UserRole, user_id)
    role = await session.get(Role, assignment.role_id)
    assert role.name == ADMIN_ROLE_NAME
    linked_permission_names = set(
        (
            await session.scalars(
                select(Permission.name)
                .join(RolePermission, RolePermission.permission_id == Permission.id)
                .where(RolePermission.role_id == role.id)
            )
        ).all()
    )
    assert linked_permission_names == set(ADMIN_PERMISSIONS)
    assert await bootstrap_administrator(session, user_id=user_id) is False
    assert len((await session.scalars(select(Role))).all()) == 1
    assert await session.scalar(select(UserRole.user_id)) == user_id


@pytest.mark.asyncio
async def test_bootstrap_requires_registered_administrator_permissions(session):
    with pytest.raises(LookupError, match="permissions are not registered"):
        await bootstrap_administrator(session, user_id=uuid4())
    await session.rollback()
    assert (await session.scalars(select(Role))).all() == []
    assert (await session.scalars(select(UserRole))).all() == []


@pytest.mark.asyncio
async def test_legacy_acm_grants_expand_to_route_permissions_idempotently(session):
    service = Service(
        identifier=ACM_SERVICE_IDENTIFIER,
        name="Access Control",
        permission_config_path="unused.py",
    )
    permission_names = set(ADMIN_PERMISSIONS) | set(LEGACY_PERMISSION_MIGRATIONS)
    permissions = {
        name: Permission(name=name, service=service)
        for name in permission_names
    }
    role = Role(name="Legacy administrator")
    session.add_all([service, role, *permissions.values()])
    await session.flush()

    legacy_names = (
        "access_control.role.manage",
        "access_control.service.manage",
    )
    session.add_all(
        [
            RolePermission(
                role_id=role.id,
                permission_id=permissions[name].id,
            )
            for name in legacy_names
        ]
    )
    await session.flush()

    await migrate_legacy_acm_permission_grants(session, service)
    await migrate_legacy_acm_permission_grants(session, service)

    assigned_names = set(
        (
            await session.scalars(
                select(Permission.name)
                .join(
                    RolePermission,
                    RolePermission.permission_id == Permission.id,
                )
                .where(RolePermission.role_id == role.id)
            )
        ).all()
    )
    expected_names = set()
    for name in legacy_names:
        expected_names.update(LEGACY_PERMISSION_MIGRATIONS[name])
    assert assigned_names == expected_names


@pytest.mark.asyncio
async def test_service_changes_are_not_committed_and_rollback_removes_them(
    session_factory,
):
    role_id = uuid4()
    async with session_factory() as session:
        role = await create_role(session, "Rollback candidate")
        role_id = role.id
        await session.rollback()

    async with session_factory() as verification_session:
        assert await verification_session.get(Role, role_id) is None


@pytest.mark.asyncio
async def test_unique_constraints_reject_duplicate_role_and_user_role_records(session):
    role = await create_role(session, "Unique")
    role_id = role.id
    user_id = uuid4()
    await assign_role(session, user_id, role_id)
    await session.commit()

    session.add(Role(name="unique"))
    with pytest.raises(IntegrityError):
        await session.commit()
    await session.rollback()

    session.add(UserRole(user_id=user_id, role_id=role_id))
    with pytest.raises(IntegrityError):
        await session.commit()
    await session.rollback()


@pytest.mark.asyncio
async def test_users_and_roles_are_isolated(session):
    first_role = await create_role(session, "First")
    second_role = await create_role(session, "Second")
    first_user, second_user = uuid4(), uuid4()
    await assign_role(session, first_user, first_role.id)
    await assign_role(session, second_user, second_role.id)

    assert (await session.get(UserRole, first_user)).role_id == first_role.id
    assert (await session.get(UserRole, second_user)).role_id == second_role.id
    assert await session.scalar(
        select(UserRole).where(
            UserRole.user_id == first_user,
            UserRole.role_id == second_role.id,
        )
    ) is None


@pytest.mark.asyncio
async def test_service_registration_reports_created_vs_existing(
    session, tmp_path, monkeypatch
):
    permission_file = tmp_path / "permissions.py"
    permission_file.write_text('add_permission("orders.read")\n', encoding="utf-8")
    monkeypatch.setattr(settings, "permission_config_root", str(tmp_path))

    created_service, created = await register_service_with_status(
        session,
        "orders",
        "Orders",
        str(permission_file),
    )
    updated_service, created_again = await register_service_with_status(
        session,
        "orders",
        "Updated Orders",
        str(permission_file),
    )

    assert created is True
    assert created_again is False
    assert updated_service.id == created_service.id
    assert updated_service.name == "Updated Orders"
