import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import select

from os_acm.cli import bootstrap
from os_acm.model import Permission, Role, RolePermission, Service, UserRole

ACM_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
def trusted_permission_root(monkeypatch):
    monkeypatch.setattr(bootstrap.settings, "permission_config_root", str(ACM_ROOT))


def _identity(user_id, *, active=True, verified=True):
    return SimpleNamespace(
        user_id=user_id,
        is_active=active,
        is_verified=verified,
    )


async def _counts(session_factory):
    async with session_factory() as session:
        return (
            len((await session.scalars(select(Service))).all()),
            len((await session.scalars(select(Permission))).all()),
            len((await session.scalars(select(Role))).all()),
            len((await session.scalars(select(RolePermission))).all()),
            len((await session.scalars(select(UserRole))).all()),
        )


@pytest.mark.asyncio
async def test_empty_database_bootstraps_acm_for_verified_auth_identity(
    session_factory, monkeypatch
):
    user_id = uuid4()
    monkeypatch.setattr(
        bootstrap,
        "get_auth_identity",
        lambda _: _identity(user_id),
    )

    initialized = await bootstrap.bootstrap_first_install(
        user_id,
        session_factory=session_factory,
    )

    assert initialized is True
    assert await _counts(session_factory) == (
        1,
        len(bootstrap.ADMIN_PERMISSIONS),
        1,
        len(bootstrap.ADMIN_PERMISSIONS),
        1,
    )
    async with session_factory() as session:
        assignment = await session.get(UserRole, user_id)
        role = await session.get(Role, assignment.role_id)
        assert role.name == bootstrap.ADMIN_ROLE_NAME


@pytest.mark.parametrize(
    ("identity_state", "message"),
    [
        (None, "does not exist"),
        ("inactive", "must be active"),
        ("unverified", "must be verified"),
    ],
)
@pytest.mark.asyncio
async def test_missing_inactive_or_unverified_identity_is_rejected(
    session_factory, monkeypatch, identity_state, message
):
    user_id = uuid4()
    identity = None
    if identity_state == "inactive":
        identity = _identity(user_id, active=False)
    elif identity_state == "unverified":
        identity = _identity(user_id, verified=False)
    monkeypatch.setattr(bootstrap, "get_auth_identity", lambda _: identity)

    with pytest.raises(bootstrap.BootstrapRefused, match=message):
        await bootstrap.bootstrap_first_install(
            user_id,
            session_factory=session_factory,
        )

    assert await _counts(session_factory) == (0, 0, 0, 0, 0)


@pytest.mark.asyncio
async def test_auth_identity_uuid_must_match_requested_uuid(
    session_factory, monkeypatch
):
    monkeypatch.setattr(
        bootstrap,
        "get_auth_identity",
        lambda _: _identity(uuid4()),
    )

    with pytest.raises(bootstrap.BootstrapRefused, match="does not match"):
        await bootstrap.bootstrap_first_install(
            uuid4(),
            session_factory=session_factory,
        )

    assert await _counts(session_factory) == (0, 0, 0, 0, 0)


@pytest.mark.asyncio
async def test_unexpected_existing_state_is_not_overwritten(
    session_factory, monkeypatch
):
    user_id = uuid4()
    monkeypatch.setattr(
        bootstrap,
        "get_auth_identity",
        lambda _: _identity(user_id),
    )
    async with session_factory() as session:
        service = Service(
            identifier="unrelated",
            name="Unrelated service",
            permission_config_path="unused.py",
        )
        role = Role(name="Existing role")
        session.add_all([service, role])
        await session.flush()
        assignment = UserRole(user_id=user_id, role_id=role.id)
        session.add(assignment)
        await session.commit()

    with pytest.raises(bootstrap.BootstrapRefused, match="unexpected state"):
        await bootstrap.bootstrap_first_install(
            user_id,
            session_factory=session_factory,
        )

    assert await _counts(session_factory) == (1, 0, 1, 0, 1)
    async with session_factory() as session:
        assert (await session.get(UserRole, user_id)).role_id == role.id


@pytest.mark.asyncio
async def test_failure_after_permission_sync_rolls_back_all_bootstrap_records(
    session_factory, monkeypatch
):
    user_id = uuid4()
    monkeypatch.setattr(
        bootstrap,
        "get_auth_identity",
        lambda _: _identity(user_id),
    )

    async def fail_bootstrap(session, user_id):
        raise RuntimeError("simulated bootstrap failure")

    monkeypatch.setattr(bootstrap, "bootstrap_administrator", fail_bootstrap)

    with pytest.raises(RuntimeError, match="simulated bootstrap failure"):
        await bootstrap.bootstrap_first_install(
            user_id,
            session_factory=session_factory,
        )

    assert await _counts(session_factory) == (0, 0, 0, 0, 0)


@pytest.mark.asyncio
async def test_exact_completed_state_is_a_safe_no_op_on_rerun(
    session_factory, monkeypatch
):
    user_id = uuid4()
    monkeypatch.setattr(
        bootstrap,
        "get_auth_identity",
        lambda _: _identity(user_id),
    )

    assert await bootstrap.bootstrap_first_install(
        user_id,
        session_factory=session_factory,
    )
    before = await _counts(session_factory)

    assert await bootstrap.bootstrap_first_install(
        user_id,
        session_factory=session_factory,
    ) is False
    expected_counts = (
        1,
        len(bootstrap.ADMIN_PERMISSIONS),
        1,
        len(bootstrap.ADMIN_PERMISSIONS),
        1,
    )
    assert await _counts(session_factory) == before == expected_counts


def test_command_requires_explicit_user_id():
    with pytest.raises(SystemExit) as result:
        bootstrap.main([])

    assert result.value.code == 2


def test_default_admin_command_provisions_then_bootstraps_verified_identity(
    monkeypatch, capsys
):
    user_id = uuid4()
    calls = []

    async def require_empty():
        calls.append("empty")

    def create_identity():
        calls.append("verified")
        return user_id

    async def bootstrap_identity(value):
        calls.append(("bootstrap", value))
        return True

    monkeypatch.setattr(bootstrap, "require_empty_acm_state", require_empty)
    monkeypatch.setattr(bootstrap, "create_default_admin_identity", create_identity)
    monkeypatch.setattr(bootstrap, "bootstrap_first_install", bootstrap_identity)

    assert bootstrap.main(["--create-default-admin"]) == 0
    assert calls == ["empty", "verified", ("bootstrap", user_id)]
    assert str(user_id) in capsys.readouterr().out


def test_default_admin_command_does_not_create_auth_account_for_nonempty_acm(
    monkeypatch,
):
    calls = []

    async def refuse_nonempty():
        calls.append("checked")
        raise bootstrap.BootstrapRefused("ACM is not empty")

    def create_identity():
        calls.append("created")
        return uuid4()

    monkeypatch.setattr(bootstrap, "require_empty_acm_state", refuse_nonempty)
    monkeypatch.setattr(bootstrap, "create_default_admin_identity", create_identity)

    assert bootstrap.main(["--create-default-admin"]) == 2
    assert calls == ["checked"]


def test_default_admin_identity_uses_auth_email_otp_before_returning(
    monkeypatch,
):
    user_id = uuid4()
    calls = []

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def query(self, _model):
            return self

        def filter(self, _expression):
            return self

        def first(self):
            return None

    class FakeColumn:
        def __eq__(self, _value):
            return None

    class FakeUser:
        username = FakeColumn()

    class FakeAuthService:
        def get_user_by_email(self, _session, email):
            calls.append(("lookup", email))
            return None

        def register_user(self, _session, email, username, password):
            calls.append(("register", email, username, password))
            return SimpleNamespace(user_id=user_id)

        def get_identity(self, _session, identity_id):
            calls.append(("identity", identity_id))
            return SimpleNamespace(user_id=user_id, is_active=True, is_verified=True)

    service = FakeAuthService()
    fake_modules = {}
    for name in (
        "os_auth",
        "os_auth.core",
        "os_auth.models",
        "os_auth.services",
    ):
        fake_module = ModuleType(name)
        fake_module.__path__ = []
        fake_modules[name] = fake_module
        monkeypatch.setitem(sys.modules, name, fake_module)

    database_module = ModuleType("os_auth.core.database")
    database_module.SessionLocal = FakeSession
    user_module = ModuleType("os_auth.models.users")
    user_module.User = FakeUser
    auth_module = ModuleType("os_auth.services.auth_services")
    auth_module.AuthError = type("AuthError", (Exception,), {})
    auth_module.AuthService = lambda: service
    auth_module.auth_service = service
    otp_module = ModuleType("os_auth.services.otp_services")
    otp_module.EmailDeliveryError = type("EmailDeliveryError", (Exception,), {})
    otp_module.issue_email_otp = lambda _session, identity_id: calls.append(
        ("issue_otp", identity_id)
    )
    otp_module.verify_email_otp = lambda _session, email, code: calls.append(
        ("verify_otp", email, code)
    )
    for name, module in (
        ("os_auth.core.database", database_module),
        ("os_auth.models.users", user_module),
        ("os_auth.services.auth_services", auth_module),
        ("os_auth.services.otp_services", otp_module),
    ):
        monkeypatch.setitem(sys.modules, name, module)

    password_prompts = iter(("Strong-password-123", "Strong-password-123", "123456"))
    monkeypatch.setattr(bootstrap, "getpass", lambda _prompt: next(password_prompts))

    assert bootstrap.create_default_admin_identity() == user_id
    assert calls == [
        ("lookup", bootstrap.DEFAULT_ADMIN_EMAIL),
        ("lookup", bootstrap.DEFAULT_ADMIN_EMAIL),
        (
            "register",
            bootstrap.DEFAULT_ADMIN_EMAIL,
            bootstrap.DEFAULT_ADMIN_USERNAME,
            "Strong-password-123",
        ),
        ("issue_otp", user_id),
        ("verify_otp", bootstrap.DEFAULT_ADMIN_EMAIL, "123456"),
        ("identity", user_id),
    ]
