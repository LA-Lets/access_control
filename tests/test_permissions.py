from uuid import uuid4

import pytest
from sqlalchemy import select

from os_acm.model import Permission, Service
from os_acm.services import (
    assign_permission,
    create_role,
    list_permissions,
    list_permission_roles,
    register_permissions,
    synchronize_permissions,
)
from os_acm.services.permissions import load_permission_config, validate_permission_name


async def _service(session, identifier="orders", config_path="not-used.py"):
    service = Service(
        identifier=identifier,
        name=identifier.title(),
        permission_config_path=config_path,
    )
    session.add(service)
    await session.flush()
    return service


@pytest.mark.asyncio
async def test_permission_name_validation(session):
    assert validate_permission_name("  orders.read.task ") == "orders.read.task"
    for invalid in ("", "Orders.Read", "orders", "orders..read"):
        with pytest.raises(ValueError):
            validate_permission_name(invalid)


@pytest.mark.asyncio
async def test_register_permissions_is_idempotent_and_deduplicates_names(session):
    service = await _service(session)
    first = await register_permissions(
        session, service, ["orders.read", "orders.read", "orders.update"]
    )
    second = await register_permissions(session, service, ["orders.read", "orders.update"])

    assert {permission.name for permission in first} == {"orders.read", "orders.update"}
    assert {permission.id for permission in first} == {permission.id for permission in second}
    assert len(await list_permissions(session, service_id=service.id)) == 2


@pytest.mark.asyncio
async def test_register_permissions_rejects_name_owned_by_another_service(session):
    owner = await _service(session, "orders")
    other = await _service(session, "billing")
    await register_permissions(session, owner, ["orders.read"])

    with pytest.raises(ValueError, match="belongs to another service"):
        await register_permissions(session, other, ["orders.read"])


@pytest.mark.asyncio
async def test_permission_lookup_and_role_relationships(session):
    service = await _service(session)
    permission = (await register_permissions(session, service, ["orders.read"]))[0]
    role = await create_role(session, "Reader")
    await assign_permission(session, role.id, permission.id)

    assert await list_permission_roles(session, permission.id) == [role]
    assert await list_permissions(session, service_id=service.id, active=True) == [permission]
    with pytest.raises(LookupError, match="Permission not found"):
        await list_permission_roles(session, uuid4())


@pytest.mark.asyncio
async def test_synchronize_permissions_reactivates_declared_and_deactivates_removed(
    session, tmp_path
):
    config = tmp_path / "orders_permissions.py"
    config.write_text(
        'add_permission("orders.read", "Read orders")\n'
        'add_permission("orders.update", "Update orders")\n',
        encoding="utf-8",
    )
    service = await _service(session, config_path=str(config))
    stale = Permission(name="orders.delete", service_id=service.id, is_active=True)
    stale_declared = Permission(
        name="orders.read",
        description="Old description",
        service_id=service.id,
        is_active=False,
    )
    session.add_all([stale, stale_declared])
    await session.flush()

    synchronized = await synchronize_permissions(session, service)

    assert {item.name for item in synchronized} == {"orders.read", "orders.update"}
    assert stale_declared.is_active is True
    assert stale_declared.description == "Read orders"
    assert stale.is_active is False
    assert {item.name for item in await list_permissions(session, service_id=service.id, active=True)} == {
        "orders.read",
        "orders.update",
    }


@pytest.mark.asyncio
async def test_permission_config_loader_rejects_nonliteral_names(session, tmp_path):
    config = tmp_path / "invalid_permissions.py"
    config.write_text(
        'permission_name = "orders.read"\nadd_permission(permission_name)\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="string literals"):
        load_permission_config(str(config))


@pytest.mark.asyncio
async def test_permission_config_loader_deduplicates_declarations(tmp_path):
    config = tmp_path / "duplicate_permissions.py"
    config.write_text(
        'add_permission("orders.read", "Read")\n'
        'add_permission("orders.read", "Read again")\n',
        encoding="utf-8",
    )

    assert load_permission_config(str(config)) == [("orders.read", "Read")]
