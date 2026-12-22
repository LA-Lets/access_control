from pathlib import Path
from inspect import getclosurevars
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException, Response
from fastapi.routing import APIRoute

from os_acm.core.config import settings
from os_acm.routes import access_control as routes
from os_acm.routes.access_control import router
from os_acm.schema import (
    AuthorizationCheckRequest,
    RoleCreate,
    RoleUpdate,
    ServiceCreate,
    UserRoleAssignment,
)
from os_acm.services.permissions import load_permission_config
from os_acm.services.permission_sources import PermissionConfigSourceUnavailable
from os_acm.services.services import ServiceAlreadyRegistered


class FakeSession:
    def __init__(self):
        self.committed = False
        self.rolled_back = False

    async def commit(self):
        self.committed = True

    async def rollback(self):
        self.rolled_back = True


def test_each_access_control_route_has_a_distinct_declared_permission():
    api_routes = [
        route for route in router.routes if isinstance(route, APIRoute)
    ]
    required_permissions = []
    internal_routes = []

    for route in api_routes:
        if route.path in {
            "/access-control/authorization/check",
            "/access-control/users/me/role",
        }:
            internal_routes.append(route)
            continue
        permission_dependencies = [
            dependency
            for dependency in route.dependant.dependencies
            if dependency.name in {"current_user", "_current_user"}
        ]
        assert len(permission_dependencies) == 1
        required = getclosurevars(
            permission_dependencies[0].call
        ).nonlocals["permission"]
        route_permissions = [required] if isinstance(required, str) else list(required)
        if route.path.endswith("/synchronize"):
            assert route_permissions == [
                routes.SERVICE_PERMISSIONS_SYNCHRONIZE_PERMISSION,
                routes.LEGACY_SERVICE_MANAGE_PERMISSION,
            ]
            required_permissions.append(route_permissions[0])
        elif (
            route.path == "/access-control/roles/{role_id}/permissions/{permission_id}"
            and "PUT" in route.methods
        ):
            assert route_permissions == [
                routes.ROLE_PERMISSION_ASSIGN_PERMISSION,
                routes.ROLE_PERMISSION_ASSIGN_ANY_PERMISSION,
            ]
            required_permissions.extend(route_permissions)
        else:
            assert len(route_permissions) == 1
            required_permissions.append(route_permissions[0])

    permission_file = (
        Path(__file__).parents[1]
        / "os_acm"
        / "integration"
        / "acm_permissions.py"
    )
    declared_names = {
        name for name, _ in load_permission_config(str(permission_file))
    }
    assert len(internal_routes) == 2
    assert len(set(required_permissions)) == len(required_permissions)
    assert set(required_permissions) == declared_names


@pytest.mark.asyncio
async def test_register_service_route_returns_the_new_service(monkeypatch):
    session = FakeSession()
    service = SimpleNamespace(identifier="orders")

    async def register(*_args):
        return service

    monkeypatch.setattr(routes, "register_service", register)
    result = await routes.register_service_route(
        ServiceCreate(
            identifier="orders",
            name="Orders",
            permission_config_path="orders_permissions.py",
        ),
        session=session,
        _current_user=object(),
    )

    assert result is service
    assert session.committed is True


@pytest.mark.asyncio
async def test_register_service_route_refuses_an_existing_identifier(monkeypatch):
    session = FakeSession()

    async def taken(*_args):
        raise ServiceAlreadyRegistered("Service already registered: orders")

    monkeypatch.setattr(routes, "register_service", taken)
    with pytest.raises(HTTPException) as error:
        await routes.register_service_route(
            ServiceCreate(
                identifier="orders",
                name="Orders",
                permission_config_path="orders_permissions.py",
            ),
            session=session,
            _current_user=object(),
        )

    assert error.value.status_code == 409
    assert session.rolled_back is True


@pytest.mark.asyncio
async def test_register_service_route_reports_github_unavailable(monkeypatch):
    session = FakeSession()

    async def unavailable(*_args):
        raise PermissionConfigSourceUnavailable("GitHub unavailable")

    monkeypatch.setattr(routes, "register_service", unavailable)

    with pytest.raises(HTTPException) as error:
        await routes.register_service_route(
            ServiceCreate(
                identifier="auth",
                name="Auth",
                permission_config_path=(
                    "https://github.com/LA-Lets/auth/blob/main/"
                    "os_auth/integration/acm_permissions.py"
                ),
            ),
            session=session,
            _current_user=object(),
        )

    assert error.value.status_code == 503
    assert session.rolled_back is True


@pytest.mark.asyncio
async def test_auth_authorization_check_requires_shared_service_token(monkeypatch):
    from fastapi import HTTPException
    from pydantic import SecretStr

    monkeypatch.setattr(settings, "authorization_token", SecretStr("shared-test-token"))
    calls = []

    async def has_permission(session, user_id, permissions, condition):
        calls.append((user_id, permissions, condition))
        return True

    monkeypatch.setattr(routes, "check_permissions", has_permission)
    request = AuthorizationCheckRequest(
        user_id=uuid4(),
        permission="auth.users.list",
    )

    with pytest.raises(HTTPException) as unauthorized:
        await routes.authorization_check_route(
            request,
            session=FakeSession(),
            service_token="wrong-token",
        )
    assert unauthorized.value.status_code == 401
    assert calls == []

    result = await routes.authorization_check_route(
        request,
        session=FakeSession(),
        service_token="shared-test-token",
    )

    assert result.allowed is True
    assert calls == [(request.user_id, ["auth.users.list"], "ALL")]


@pytest.mark.asyncio
async def test_auth_authorization_check_requires_configured_service_token(monkeypatch):
    from fastapi import HTTPException

    monkeypatch.setattr(settings, "authorization_token", None)
    request = AuthorizationCheckRequest(
        user_id=uuid4(),
        permission="auth.users.list",
    )

    with pytest.raises(HTTPException) as error:
        await routes.authorization_check_route(
            request,
            session=FakeSession(),
            service_token="any-token",
        )

    assert error.value.status_code == 503


@pytest.mark.asyncio
async def test_assign_user_role_checks_target_auth_identity_before_mutation(monkeypatch):
    user_id = uuid4()
    role_id = uuid4()
    actor_id = uuid4()
    session = FakeSession()
    calls = []

    async def verify_target(target_id):
        calls.append(("verify", target_id))

    async def assign(session_arg, target_id, assigned_role_id, *, actor_user_id=None):
        calls.append(("assign", target_id, assigned_role_id, actor_user_id))
        return SimpleNamespace(user_id=target_id, role_id=assigned_role_id)

    monkeypatch.setattr(routes, "require_active_auth_identity", verify_target)
    monkeypatch.setattr(routes, "assign_role", assign)

    result = await routes.assign_user_role_route(
        user_id,
        UserRoleAssignment(user_id=user_id, role_id=role_id),
        session=session,
        _current_user=SimpleNamespace(user_id=actor_id),
    )

    assert result.user_id == user_id
    assert calls == [("verify", user_id), ("assign", user_id, role_id, actor_id)]
    assert session.committed is True


@pytest.mark.asyncio
async def test_remove_permission_route_maps_missing_assignment_to_404(monkeypatch):
    session = FakeSession()

    async def remove(*_args, **_kwargs):
        raise LookupError("Role permission assignment not found")

    monkeypatch.setattr(routes, "remove_permission", remove)

    with pytest.raises(HTTPException) as not_found:
        await routes.remove_permission_route(
            uuid4(),
            uuid4(),
            session=session,
            current_user=SimpleNamespace(user_id=uuid4()),
        )

    assert not_found.value.status_code == 404
    assert session.rolled_back is True


@pytest.mark.asyncio
async def test_role_permissions_route_maps_unknown_role_to_404(monkeypatch):
    async def missing_role(*_args):
        raise LookupError("Role not found")

    monkeypatch.setattr(routes, "list_role_permissions", missing_role)

    with pytest.raises(HTTPException) as not_found:
        await routes.role_permissions_route(uuid4(), session=FakeSession())

    assert not_found.value.status_code == 404


@pytest.mark.asyncio
async def test_assign_permission_route_passes_actor_and_maps_permission_error_to_403(
    monkeypatch,
):
    role_id = uuid4()
    permission_id = uuid4()
    actor_id = uuid4()
    session = FakeSession()
    calls = []

    async def assign(session_arg, r_id, p_id, *, actor_user_id=None):
        calls.append((session_arg, r_id, p_id, actor_user_id))

    monkeypatch.setattr(routes, "assign_permission", assign)
    await routes.assign_permission_route(
        role_id,
        permission_id,
        session=session,
        current_user=SimpleNamespace(user_id=actor_id),
    )

    assert calls == [(session, role_id, permission_id, actor_id)]
    assert session.committed is True

    failing_session = FakeSession()

    async def deny(*_args, **_kwargs):
        raise PermissionError("Cannot assign a permission you do not hold")

    monkeypatch.setattr(routes, "assign_permission", deny)
    with pytest.raises(HTTPException) as forbidden:
        await routes.assign_permission_route(
            role_id,
            permission_id,
            session=failing_session,
            current_user=SimpleNamespace(user_id=actor_id),
        )

    assert forbidden.value.status_code == 403
    assert failing_session.rolled_back is True


@pytest.mark.asyncio
async def test_assign_permission_route_rejects_user_without_uuid():
    with pytest.raises(HTTPException) as unauthenticated:
        await routes.assign_permission_route(
            uuid4(),
            uuid4(),
            session=FakeSession(),
            current_user=object(),
        )

    assert unauthenticated.value.status_code == 401


@pytest.mark.asyncio
async def test_role_and_user_role_routes_forward_actor_and_map_permission_error_to_403(
    monkeypatch,
):
    actor_id = uuid4()
    role_id = uuid4()
    permission_id = uuid4()
    target_user_id = uuid4()
    actor = SimpleNamespace(user_id=actor_id)

    async def verify_target(_target_id):
        return target_user_id

    monkeypatch.setattr(routes, "require_active_auth_identity", verify_target)

    # Success forwarding checks
    recorded = []

    async def ok_remove_perm(session, r_id, p_id, *, actor_user_id=None):
        recorded.append(("remove_perm", r_id, p_id, actor_user_id))

    async def ok_update(session, r_id, *, name=None, description=None, actor_user_id=None):
        recorded.append(("update_role", r_id, actor_user_id))
        return SimpleNamespace(id=r_id, name="Updated")

    async def ok_clone(session, r_id, name, description=None, *, actor_user_id=None):
        recorded.append(("clone_role", r_id, actor_user_id))
        return SimpleNamespace(id=uuid4(), name=name)

    async def ok_delete(session, r_id, *, actor_user_id=None):
        recorded.append(("delete_role", r_id, actor_user_id))

    async def ok_remove_role(session, u_id, *, actor_user_id=None):
        recorded.append(("remove_role", u_id, actor_user_id))

    monkeypatch.setattr(routes, "remove_permission", ok_remove_perm)
    monkeypatch.setattr(routes, "update_role", ok_update)
    monkeypatch.setattr(routes, "clone_role", ok_clone)
    monkeypatch.setattr(routes, "delete_role", ok_delete)
    monkeypatch.setattr(routes, "remove_role", ok_remove_role)

    await routes.remove_permission_route(
        role_id, permission_id, session=FakeSession(), current_user=actor
    )
    await routes.update_role_route(
        role_id, RoleUpdate(description="x"), session=FakeSession(), current_user=actor
    )
    await routes.clone_role_route(
        role_id, RoleCreate(name="Copy"), session=FakeSession(), _current_user=actor
    )
    await routes.delete_role_route(role_id, session=FakeSession(), current_user=actor)
    await routes.remove_user_role_route(
        target_user_id, session=FakeSession(), _current_user=actor
    )

    assert recorded == [
        ("remove_perm", role_id, permission_id, actor_id),
        ("update_role", role_id, actor_id),
        ("clone_role", role_id, actor_id),
        ("delete_role", role_id, actor_id),
        ("remove_role", target_user_id, actor_id),
    ]

    # PermissionError -> 403 + rollback checks
    async def deny(*_args, **_kwargs):
        raise PermissionError("Forbidden by hierarchy")

    monkeypatch.setattr(routes, "remove_permission", deny)
    monkeypatch.setattr(routes, "update_role", deny)
    monkeypatch.setattr(routes, "clone_role", deny)
    monkeypatch.setattr(routes, "delete_role", deny)
    monkeypatch.setattr(routes, "assign_role", deny)
    monkeypatch.setattr(routes, "remove_role", deny)

    calls = [
        lambda s: routes.remove_permission_route(role_id, permission_id, session=s, current_user=actor),
        lambda s: routes.update_role_route(role_id, RoleUpdate(description="x"), session=s, current_user=actor),
        lambda s: routes.clone_role_route(role_id, RoleCreate(name="Copy"), session=s, _current_user=actor),
        lambda s: routes.delete_role_route(role_id, session=s, current_user=actor),
        lambda s: routes.assign_user_role_route(
            target_user_id,
            UserRoleAssignment(user_id=target_user_id, role_id=role_id),
            session=s,
            _current_user=actor,
        ),
        lambda s: routes.remove_user_role_route(target_user_id, session=s, _current_user=actor),
    ]
    for invoke in calls:
        session = FakeSession()
        with pytest.raises(HTTPException) as forbidden:
            await invoke(session)
        assert forbidden.value.status_code == 403
        assert session.rolled_back is True


@pytest.mark.asyncio
async def test_get_my_role_endpoint_returns_scoped_active_data_with_no_store(
    session,
    monkeypatch,
):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from os_acm.core.database import get_db
    from os_acm.model import Permission, Role, RolePermission, Service, UserRole
    from os_acm.services.access import get_current_user

    user_id = uuid4()
    other_user_id = uuid4()
    unassigned_user_id = uuid4()

    service_active = Service(
        identifier="oms",
        name="OMS",
        permission_config_path="acm_permissions.py",
        is_active=True,
    )
    service_inactive = Service(
        identifier="legacy",
        name="Legacy",
        permission_config_path="acm_permissions.py",
        is_active=False,
    )
    session.add_all([service_active, service_inactive])
    await session.flush()

    perm_dar = Permission(name="oms.dar.list", service_id=service_active.id, is_active=True)
    perm_expense = Permission(name="oms.expense.create", service_id=service_active.id, is_active=True)
    perm_inactive = Permission(name="oms.secret.read", service_id=service_active.id, is_active=False)
    perm_inactive_svc = Permission(name="legacy.read", service_id=service_inactive.id, is_active=True)
    session.add_all([perm_dar, perm_expense, perm_inactive, perm_inactive_svc])
    await session.flush()

    role_sales = Role(name="Sales Executive", level=1, is_active=True)
    role_inactive = Role(name="Old Role", level=5, is_active=False)
    session.add_all([role_sales, role_inactive])
    await session.flush()

    session.add_all(
        [
            RolePermission(role_id=role_sales.id, permission_id=perm_dar.id),
            RolePermission(role_id=role_sales.id, permission_id=perm_expense.id),
            RolePermission(role_id=role_sales.id, permission_id=perm_inactive.id),
            RolePermission(role_id=role_sales.id, permission_id=perm_inactive_svc.id),
            UserRole(user_id=user_id, role_id=role_sales.id),
            UserRole(user_id=other_user_id, role_id=role_inactive.id),
        ]
    )
    await session.commit()

    test_app = FastAPI()
    test_app.include_router(router)
    active_user = {"id": user_id}

    async def override_db():
        yield session

    async def override_current_user():
        return SimpleNamespace(id=active_user["id"], user_id=active_user["id"])

    test_app.dependency_overrides[get_db] = override_db
    test_app.dependency_overrides[get_current_user] = override_current_user

    with TestClient(test_app) as client:
        # 1. Authenticated user gets own active role & active permissions with Cache-Control: no-store
        res = client.get("/access-control/users/me/role")
        assert res.status_code == 200
        assert res.headers.get("cache-control") == "no-store"
        assert res.json() == {
            "role_id": str(role_sales.id),
            "role_name": "Sales Executive",
            "level": 1,
            "permissions": ["oms.dar.list", "oms.expense.create"],
        }

        # 2. Existing admin endpoints remain 403 Forbidden for normal users
        assert client.get(f"/access-control/users/{other_user_id}/role").status_code == 403
        assert client.get("/access-control/roles").status_code == 403

        # 3. Inactive role user gets empty/null summary
        active_user["id"] = other_user_id
        inactive_res = client.get("/access-control/users/me/role")
        assert inactive_res.status_code == 200
        assert inactive_res.headers.get("cache-control") == "no-store"
        assert inactive_res.json() == {
            "role_id": None,
            "role_name": None,
            "level": 0,
            "permissions": [],
        }

        # 4. Unassigned user gets empty/null summary
        active_user["id"] = unassigned_user_id
        unassigned_res = client.get("/access-control/users/me/role")
        assert unassigned_res.status_code == 200
        assert unassigned_res.headers.get("cache-control") == "no-store"
        assert unassigned_res.json() == {
            "role_id": None,
            "role_name": None,
            "level": 0,
            "permissions": [],
        }


@pytest.mark.asyncio
async def test_list_services_returns_active_and_deactivated_and_supports_active_filter(
    session,
):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from os_acm.core.database import get_db
    from os_acm.model import Permission, Role, RolePermission, Service, UserRole
    from os_acm.services.access import get_current_user

    admin_id = uuid4()
    svc_active = Service(
        identifier="oms",
        name="OMS",
        permission_config_path="acm_permissions.py",
        is_active=True,
    )
    svc_other = Service(
        identifier="billing",
        name="Billing",
        permission_config_path="acm_permissions.py",
        is_active=True,
    )
    session.add_all([svc_active, svc_other])
    await session.flush()

    perm_list = Permission(name="access_control.service.list", service_id=svc_active.id, is_active=True)
    perm_toggle = Permission(
        name="access_control.service.active.update",
        service_id=svc_active.id,
        is_active=True,
    )
    session.add_all([perm_list, perm_toggle])
    await session.flush()

    admin_role = Role(name="Admin", level=100, is_active=True)
    session.add(admin_role)
    await session.flush()
    session.add_all(
        [
            RolePermission(role_id=admin_role.id, permission_id=perm_list.id),
            RolePermission(role_id=admin_role.id, permission_id=perm_toggle.id),
            UserRole(user_id=admin_id, role_id=admin_role.id),
        ]
    )
    await session.commit()

    test_app = FastAPI()
    test_app.include_router(router)

    async def override_db():
        yield session

    async def override_current_user():
        return SimpleNamespace(id=admin_id, user_id=admin_id)

    test_app.dependency_overrides[get_db] = override_db
    test_app.dependency_overrides[get_current_user] = override_current_user

    with TestClient(test_app) as client:
        # Deactivate billing service
        deact = client.patch(
            f"/access-control/services/{svc_other.id}/active",
            json={"active": False},
        )
        assert deact.status_code == 200
        assert deact.json()["is_active"] is False

        # Default GET /services returns both active and deactivated services
        all_res = client.get("/access-control/services")
        assert all_res.status_code == 200
        assert [s["identifier"] for s in all_res.json()] == ["billing", "oms"]
        assert all_res.json()[0]["is_active"] is False

        # ?active=true returns only active services
        true_res = client.get("/access-control/services?active=true")
        assert true_res.status_code == 200
        assert [s["identifier"] for s in true_res.json()] == ["oms"]

        # ?active=false returns only deactivated services
        false_res = client.get("/access-control/services?active=false")
        assert false_res.status_code == 200
        assert [s["identifier"] for s in false_res.json()] == ["billing"]

        # Reactivate billing service
        react = client.patch(
            f"/access-control/services/{svc_other.id}/active",
            json={"active": True},
        )
        assert react.status_code == 200
        assert react.json()["is_active"] is True
