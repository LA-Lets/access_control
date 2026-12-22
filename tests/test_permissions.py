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
from os_acm.services import permission_sources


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
    other = await _service(session, "orders.archive")
    await register_permissions(session, owner, ["orders.archive.read"])

    with pytest.raises(ValueError, match="belongs to another service"):
        await register_permissions(session, other, ["orders.archive.read"])


@pytest.mark.asyncio
async def test_services_can_only_declare_permissions_in_their_own_namespace(session, tmp_path):
    config = tmp_path / "billing_permissions.py"
    config.write_text('add_permission("orders.refund")\n', encoding="utf-8")
    billing = await _service(session, "billing", str(config))

    with pytest.raises(ValueError, match="must start with"):
        await register_permissions(session, billing, ["orders.refund"])
    with pytest.raises(ValueError, match="must start with"):
        await synchronize_permissions(session, billing)
    # "billing" is not a prefix of another service that merely starts the same way.
    with pytest.raises(ValueError, match="must start with"):
        await register_permissions(session, billing, ["billing_admin.read"])
    assert await list_permissions(session) == []

    dashed = await _service(session, "stock-room")
    await register_permissions(session, dashed, ["stock-room.read", "stock_room.write"])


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


def test_github_branch_source_is_pinned_to_a_commit(monkeypatch):
    commit_sha = "a" * 40
    requests = []

    def request_github(host, path, headers):
        requests.append((host, path))
        if host == "api.github.com":
            return ('{"object":{"sha":"' + commit_sha + '"}}').encode()
        return b'add_permission("auth.users.list", "List Auth users")\n'

    monkeypatch.setattr(permission_sources, "_request_github", request_github)

    path = permission_sources.resolve_permission_config_path(
        "https://github.com/LA-Lets/auth/blob/main/"
        "os_auth/integration/acm_permissions.py"
    )

    assert path == (
        "https://raw.githubusercontent.com/LA-Lets/auth/"
        f"{commit_sha}/os_auth/integration/acm_permissions.py"
    )
    assert requests[0] == ("api.github.com", "/repos/LA-Lets/auth/git/ref/heads/main")
    assert requests[1][0] == "raw.githubusercontent.com"


def test_github_pinned_permission_config_is_parsed_on_sync_source(monkeypatch):
    commit_sha = "b" * 40
    source = (
        "add_permission('auth.users.register', 'Register Auth users')\n"
        "add_permission('auth.users.list', 'List Auth users')\n"
    )
    requests = []

    def request_github(host, path, headers):
        requests.append((host, path))
        return source.encode()

    monkeypatch.setattr(permission_sources, "_request_github", request_github)

    declarations = load_permission_config(
        "https://raw.githubusercontent.com/LA-Lets/auth/"
        f"{commit_sha}/os_auth/integration/acm_permissions.py"
    )

    assert declarations == [
        ("auth.users.register", "Register Auth users"),
        ("auth.users.list", "List Auth users"),
    ]
    assert requests == [
        (
            "raw.githubusercontent.com",
            f"/LA-Lets/auth/{commit_sha}/os_auth/integration/acm_permissions.py",
        )
    ]


@pytest.mark.parametrize(
    "source",
    [
        "https://example.com/other/repo/blob/main/permissions.py",
        "https://github.com/slime306-sky/oms/blob/main/README.md",
        "https://raw.githubusercontent.com/LA-Lets/auth/main/"
        "os_auth/integration/acm_permissions.py",
        "http://github.com/LA-Lets/auth/blob/main/"
        "os_auth/integration/acm_permissions.py",
    ],
)
def test_permission_sources_reject_untrusted_or_unpinned_urls(source):
    with pytest.raises(ValueError):
        permission_sources.resolve_permission_config_path(source)


def test_permission_sources_accept_each_approved_repository(monkeypatch):
    import json

    commit_sha = "b" * 40
    requests = []

    def fake_request(host, path, headers):
        requests.append((host, path))
        if host == "api.github.com":
            return json.dumps({"object": {"sha": commit_sha}}).encode("utf-8")
        return b'from os_acm.integration import add_permission\nadd_permission("oms.employee.list", "List")\n'

    monkeypatch.setattr(permission_sources, "_request_github", fake_request)

    resolved = permission_sources.resolve_permission_config_path(
        "https://github.com/slime306-sky/oms/blob/main/os_oms/integration/acm_permissions.py"
    )
    assert resolved == (
        f"https://raw.githubusercontent.com/slime306-sky/oms/{commit_sha}/"
        "os_oms/integration/acm_permissions.py"
    )
    assert requests[0] == ("api.github.com", "/repos/slime306-sky/oms/git/ref/heads/main")
    assert requests[1] == (
        "raw.githubusercontent.com",
        f"/slime306-sky/oms/{commit_sha}/os_oms/integration/acm_permissions.py",
    )


_UNAPPROVED = "https://github.com/someone-else/oms/blob/main/permissions.py"


def test_permission_sources_reject_unapproved_repositories_and_branches(monkeypatch):
    monkeypatch.setattr(
        permission_sources, "_request_github", lambda *_: pytest.fail("must not be fetched")
    )
    sha = "c" * 40
    for source in (
        _UNAPPROVED,
        f"https://raw.githubusercontent.com/someone-else/oms/{sha}/permissions.py",
        "https://github.com/LA-Lets/auth/blob/unreviewed/permissions.py",
    ):
        with pytest.raises(ValueError, match="not approved"):
            permission_sources.resolve_permission_config_path(source)
    # A path stored before the allowlist existed is rejected when it is next read.
    with pytest.raises(ValueError, match="not approved"):
        load_permission_config(
            f"https://raw.githubusercontent.com/someone-else/oms/{sha}/permissions.py"
        )


@pytest.mark.parametrize(
    ("comparison", "accepted"),
    [("identical", True), ("behind", True), ("ahead", False), ("diverged", False)],
)
def test_pinned_commits_must_already_be_on_an_approved_branch(monkeypatch, comparison, accepted):
    sha = "d" * 40
    requests = []

    def request_github(host, path, headers):
        requests.append(path)
        if host == "api.github.com":
            return ('{"status":"' + comparison + '"}').encode()
        return b'add_permission("auth.users.list")\n'

    monkeypatch.setattr(permission_sources, "_request_github", request_github)
    for source in (
        f"https://raw.githubusercontent.com/LA-Lets/auth/{sha}/permissions.py",
        f"https://github.com/LA-Lets/auth/blob/{sha}/permissions.py",
    ):
        requests.clear()
        if accepted:
            assert permission_sources.resolve_permission_config_path(source).count(sha) == 1
        else:
            with pytest.raises(ValueError, match="not on an approved branch"):
                permission_sources.resolve_permission_config_path(source)
        assert requests[0] == f"/repos/LA-Lets/auth/compare/main...{sha}"
