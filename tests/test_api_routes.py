from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException, Response

from os_acm.routes import access_control as routes
from os_acm.schema import ServiceCreate, UserRoleAssignment


class FakeSession:
    def __init__(self):
        self.committed = False
        self.rolled_back = False

    async def commit(self):
        self.committed = True

    async def rollback(self):
        self.rolled_back = True


@pytest.mark.asyncio
@pytest.mark.parametrize(("created", "expected_status"), [(True, 201), (False, 200)])
async def test_register_service_route_returns_status_for_create_or_update(
    monkeypatch, created, expected_status
):
    session = FakeSession()
    response = Response()
    service = SimpleNamespace(identifier="orders")

    async def register(*_args):
        return service, created

    monkeypatch.setattr(routes, "register_service_with_status", register)
    result = await routes.register_service_route(
        ServiceCreate(
            identifier="orders",
            name="Orders",
            permission_config_path="orders_permissions.py",
        ),
        response=response,
        session=session,
        _current_user=object(),
    )

    assert result is service
    assert response.status_code == expected_status
    assert session.committed is True


@pytest.mark.asyncio
async def test_assign_user_role_checks_target_auth_identity_before_mutation(monkeypatch):
    user_id = uuid4()
    role_id = uuid4()
    session = FakeSession()
    calls = []

    async def verify_target(target_id):
        calls.append(("verify", target_id))

    async def assign(session_arg, target_id, assigned_role_id):
        calls.append(("assign", target_id, assigned_role_id))
        return SimpleNamespace(user_id=target_id, role_id=assigned_role_id)

    monkeypatch.setattr(routes, "require_active_auth_identity", verify_target)
    monkeypatch.setattr(routes, "assign_role", assign)

    result = await routes.assign_user_role_route(
        user_id,
        UserRoleAssignment(user_id=user_id, role_id=role_id),
        session=session,
        _current_user=object(),
    )

    assert result.user_id == user_id
    assert calls == [("verify", user_id), ("assign", user_id, role_id)]
    assert session.committed is True


@pytest.mark.asyncio
async def test_remove_permission_route_maps_missing_assignment_to_404(monkeypatch):
    session = FakeSession()

    async def remove(*_args):
        raise LookupError("Role permission assignment not found")

    monkeypatch.setattr(routes, "remove_permission", remove)

    with pytest.raises(HTTPException) as not_found:
        await routes.remove_permission_route(
            uuid4(),
            uuid4(),
            session=session,
            current_user=object(),
        )

    assert not_found.value.status_code == 404
    assert session.rolled_back is True
