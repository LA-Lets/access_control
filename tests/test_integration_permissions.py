from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

from os_acm.integration import permissions


async def _current_user():
    return None


def _allow_permission_checks(monkeypatch):
    calls = []

    async def allow(session, user_id, requested, condition):
        calls.append((session, user_id, requested, condition))
        return True

    monkeypatch.setattr(permissions, "check_permissions", allow)
    return calls


@pytest.mark.asyncio
async def test_tms_user_uses_auth_user_id_instead_of_integer_id(monkeypatch):
    calls = _allow_permission_checks(monkeypatch)
    auth_user_id = uuid4()
    user = SimpleNamespace(id=42, auth_user_id=auth_user_id)
    dependency = permissions.require_permission("orders.read", current_user=_current_user)
    session = object()

    result = await dependency(user=user, session=session)

    assert result is user
    assert calls == [(session, auth_user_id, ["orders.read"], "ALL")]


@pytest.mark.asyncio
async def test_auth_style_user_id_uuid_is_supported(monkeypatch):
    calls = _allow_permission_checks(monkeypatch)
    user_id = uuid4()
    user = SimpleNamespace(user_id=user_id)
    dependency = permissions.require_permission("orders.read", current_user=_current_user)

    await dependency(user=user, session=object())

    assert calls[0][1] == user_id


@pytest.mark.asyncio
async def test_uuid_id_is_supported(monkeypatch):
    calls = _allow_permission_checks(monkeypatch)
    user_id = uuid4()
    user = SimpleNamespace(id=user_id)
    dependency = permissions.require_permission("orders.read", current_user=_current_user)

    await dependency(user=user, session=object())

    assert calls[0][1] == user_id


@pytest.mark.asyncio
async def test_integer_only_id_is_rejected(monkeypatch):
    calls = _allow_permission_checks(monkeypatch)
    user = SimpleNamespace(id=42)
    dependency = permissions.require_permission("orders.read", current_user=_current_user)

    with pytest.raises(HTTPException) as unauthenticated:
        await dependency(user=user, session=object())

    assert unauthenticated.value.status_code == 401
    assert calls == []


@pytest.mark.asyncio
async def test_user_without_identity_is_rejected(monkeypatch):
    calls = _allow_permission_checks(monkeypatch)
    dependency = permissions.require_permission("orders.read", current_user=_current_user)

    with pytest.raises(HTTPException) as unauthenticated:
        await dependency(user=object(), session=object())

    assert unauthenticated.value.status_code == 401
    assert calls == []


@pytest.mark.asyncio
async def test_valid_uuid_without_requested_permission_is_forbidden(session):
    user_id = uuid4()
    dependency = permissions.require_permission("orders.read", current_user=_current_user)

    with pytest.raises(HTTPException) as forbidden:
        await dependency(user=SimpleNamespace(user_id=user_id), session=session)

    assert forbidden.value.status_code == 403
