from contextlib import nullcontext
from types import SimpleNamespace
from uuid import uuid4

import jwt
import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

from os_acm.model import Permission, Role, Service
from os_acm.services import (
    assign_permission,
    assign_role,
    check_permission,
    check_permissions,
    create_role,
    get_role_permissions,
)
from os_acm.services import access
from os_acm.services.access import CurrentUser, get_current_user, require_permission


async def _grant(session, role, name="orders.read"):
    service = Service(
        identifier=f"service-{uuid4()}",
        name="Orders",
        permission_config_path="not-used.py",
    )
    session.add(service)
    await session.flush()
    permission = Permission(name=name, service_id=service.id)
    session.add(permission)
    await session.flush()
    await assign_permission(session, role.id, permission.id)
    return service, permission


@pytest.mark.asyncio
async def test_check_permission_accepts_user_uuid_or_role(session):
    role = await create_role(session, "Reader")
    _, permission = await _grant(session, role)
    user_id = uuid4()
    await assign_role(session, user_id, role.id)

    assert await check_permission(session, user_id, permission.name) is True
    assert await check_permission(session, role, permission.name) is True
    assert await check_permission(session, user_id, "orders.update") is False
    assert await get_role_permissions(session, role) == {permission.name}
    assert await check_permission(session, uuid4(), permission.name) is False


@pytest.mark.asyncio
async def test_check_permissions_supports_all_any_and_fails_closed(session):
    role = await create_role(session, "Reader")
    _, permission = await _grant(session, role)
    user_id = uuid4()
    await assign_role(session, user_id, role.id)

    assert await check_permissions(
        session, user_id, [permission.name, "orders.update"], condition="ALL"
    ) is False
    assert await check_permissions(
        session, user_id, [permission.name, "orders.update"], condition="ANY"
    ) is True
    assert await check_permissions(session, user_id, [permission.name], condition="ALL") is True
    assert await check_permissions(session, user_id, [], condition="ANY") is False
    assert await check_permissions(session, user_id, [permission.name], condition="INVALID") is False
    assert await check_permissions(session, uuid4(), [permission.name]) is False


@pytest.mark.asyncio
async def test_inactive_role_permission_or_service_cannot_authorize(session):
    role = await create_role(session, "Reader")
    service, permission = await _grant(session, role)
    user_id = uuid4()
    await assign_role(session, user_id, role.id)

    permission.is_active = False
    await session.flush()
    assert await check_permission(session, user_id, permission.name) is False
    permission.is_active = True
    service.is_active = False
    await session.flush()
    assert await check_permission(session, user_id, permission.name) is False
    service.is_active = True
    role.is_active = False
    await session.flush()
    assert await check_permission(session, user_id, permission.name) is False
    assert await check_permission(session, role, permission.name) is False


@pytest.mark.asyncio
async def test_get_role_permissions_returns_empty_for_missing_or_inactive_role(session):
    assert await get_role_permissions(session, uuid4()) == set()
    role = await create_role(session, "Inactive")
    role.is_active = False
    await session.flush()
    assert await get_role_permissions(session, role.id) == set()


@pytest.mark.asyncio
async def test_require_permission_rejects_missing_identity_and_forbidden_user(session):
    dependency = require_permission("orders.read")

    class NoIdentity:
        pass

    with pytest.raises(HTTPException) as missing_identity:
        await dependency(current_user=NoIdentity(), session=session)
    assert missing_identity.value.status_code == 401

    with pytest.raises(HTTPException) as forbidden:
        await dependency(current_user=type("User", (), {"user_id": uuid4()})(), session=session)
    assert forbidden.value.status_code == 403


@pytest.mark.asyncio
async def test_require_permission_returns_current_user_when_authorized(session):
    role = await create_role(session, "Reader")
    _, permission = await _grant(session, role)
    user_id = uuid4()
    await assign_role(session, user_id, role.id)
    current_user = type("User", (), {"user_id": user_id})()
    dependency = require_permission(permission.name)

    assert await dependency(current_user=current_user, session=session) is current_user


@pytest.mark.asyncio
async def test_current_user_rejects_missing_bearer_credentials():
    with pytest.raises(HTTPException) as unauthenticated:
        await get_current_user(None)
    assert unauthenticated.value.status_code == 401


def _stub_auth(
    monkeypatch, *, claims=None, identity=None, token_error=None, session_active=True
):
    class FakeAuthService:
        def __init__(self):
            self.verified_tokens = []
            self.identity_lookups = []

        def verify_access_token(self, token):
            self.verified_tokens.append(token)
            if token_error is not None:
                raise token_error
            return claims

        def get_identity(self, session, user_id):
            self.identity_lookups.append(user_id)
            return identity

        def is_session_active(self, session, token_claims):
            assert token_claims is claims
            return session_active

    service = FakeAuthService()
    monkeypatch.setattr(
        access,
        "_auth_service_and_session_factory",
        lambda: (service, lambda: nullcontext(object())),
    )
    return service


def _bearer(token="signed-token"):
    return HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)


@pytest.mark.asyncio
async def test_current_user_resolves_active_verified_auth_identity(monkeypatch):
    user_id = uuid4()
    identity = SimpleNamespace(user_id=user_id, is_active=True, is_verified=True)
    service = _stub_auth(monkeypatch, claims={"sub": str(user_id)}, identity=identity)

    current_user = await get_current_user(_bearer())

    assert current_user.id == user_id
    assert current_user.user_id == user_id
    assert type(current_user.user_id) is type(user_id)
    assert service.verified_tokens == ["signed-token"]
    assert service.identity_lookups == [user_id]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "token_error",
    [jwt.InvalidTokenError("invalid"), jwt.ExpiredSignatureError("expired")],
)
async def test_current_user_rejects_invalid_or_expired_token(monkeypatch, token_error):
    _stub_auth(monkeypatch, token_error=token_error)

    with pytest.raises(HTTPException) as unauthenticated:
        await get_current_user(_bearer())

    assert unauthenticated.value.status_code == 401


@pytest.mark.asyncio
async def test_current_user_rejects_missing_auth_identity(monkeypatch):
    _stub_auth(monkeypatch, claims={"sub": str(uuid4())}, identity=None)

    with pytest.raises(HTTPException) as unauthenticated:
        await get_current_user(_bearer())

    assert unauthenticated.value.status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("is_active", "is_verified"),
    [(False, True), (True, False)],
)
async def test_current_user_rejects_inactive_or_unverified_identity(
    monkeypatch, is_active, is_verified
):
    user_id = uuid4()
    identity = SimpleNamespace(
        user_id=user_id,
        is_active=is_active,
        is_verified=is_verified,
    )
    _stub_auth(monkeypatch, claims={"sub": str(user_id)}, identity=identity)

    with pytest.raises(HTTPException) as unauthenticated:
        await get_current_user(_bearer())

    assert unauthenticated.value.status_code == 401


@pytest.mark.asyncio
async def test_current_user_rejects_token_from_an_ended_session(monkeypatch):
    user_id = uuid4()
    identity = SimpleNamespace(user_id=user_id, is_active=True, is_verified=True)
    _stub_auth(
        monkeypatch, claims={"sub": str(user_id)}, identity=identity, session_active=False
    )

    with pytest.raises(HTTPException) as unauthenticated:
        await get_current_user(_bearer())

    assert unauthenticated.value.status_code == 401


@pytest.mark.asyncio
async def test_current_user_rejects_malformed_uuid_subject(monkeypatch):
    _stub_auth(
        monkeypatch,
        claims={"sub": "not-a-uuid"},
        identity=SimpleNamespace(is_active=True, is_verified=True),
    )

    with pytest.raises(HTTPException) as unauthenticated:
        await get_current_user(_bearer())

    assert unauthenticated.value.status_code == 401


@pytest.mark.asyncio
async def test_require_active_auth_identity_returns_existing_active_uuid(monkeypatch):
    user_id = uuid4()
    _stub_auth(
        monkeypatch,
        identity=SimpleNamespace(user_id=user_id, is_active=True, is_verified=False),
    )

    assert await access.require_active_auth_identity(user_id) == user_id


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "identity",
    [
        None,
        SimpleNamespace(user_id=uuid4(), is_active=True, is_verified=True),
        SimpleNamespace(user_id=uuid4(), is_active=False, is_verified=True),
    ],
)
async def test_require_active_auth_identity_rejects_missing_mismatched_or_inactive(
    monkeypatch, identity
):
    user_id = uuid4()
    _stub_auth(monkeypatch, identity=identity)

    with pytest.raises(HTTPException) as not_found:
        await access.require_active_auth_identity(user_id)

    assert not_found.value.status_code == 404


@pytest.mark.asyncio
async def test_require_permission_denies_user_missing_requested_permission(session):
    role = await create_role(session, "No grants")
    user_id = uuid4()
    await assign_role(session, user_id, role.id)
    dependency = require_permission("orders.read")

    with pytest.raises(HTTPException) as forbidden:
        await dependency(current_user=CurrentUser(user_id), session=session)

    assert forbidden.value.status_code == 403
