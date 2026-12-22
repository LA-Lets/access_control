import ast
import asyncio
import re
from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from os_acm.model import Permission, Role, RolePermission, Service
from os_acm.services.permission_sources import read_permission_config_source

PERMISSION_PATTERN = re.compile(r"^[a-z0-9]+(?:[._-][a-z0-9]+)+$")


def validate_permission_name(name: str) -> str:
    normalized = name.strip()
    if not PERMISSION_PATTERN.fullmatch(normalized):
        raise ValueError("Permission must match module.resource.action in lowercase")
    return normalized


def require_service_prefix(service: Service, names: Iterable[str]) -> None:
    """A service may only declare permissions in its own namespace."""
    prefixes = (f"{service.identifier}.", f"{service.identifier.replace('-', '_')}.")
    for name in names:
        if not name.startswith(prefixes):
            raise ValueError(f"Permission {name!r} must start with {prefixes[-1]!r}")


async def register_permissions(
    session: AsyncSession,
    service: Service,
    permissions: Iterable[str],
) -> list[Permission]:
    """Register service permissions safely on startup; repeated calls are idempotent."""
    names = list(dict.fromkeys(validate_permission_name(name) for name in permissions))
    if not names:
        return []
    require_service_prefix(service, names)
    existing = {
        permission.name: permission
        for permission in (
            await session.scalars(select(Permission).where(Permission.name.in_(names)))
        ).all()
    }
    registered: list[Permission] = []
    for name in names:
        permission = existing.get(name)
        if permission is None:
            permission = Permission(name=name, service_id=service.id)
            session.add(permission)
            await session.flush()
        elif permission.service_id != service.id:
            raise ValueError(f"Permission {name!r} belongs to another service")
        permission.is_active = True
        registered.append(permission)
    return registered


async def list_permissions(
    session: AsyncSession,
    *,
    service_id=None,
    active: bool | None = None,
) -> list[Permission]:
    statement = select(Permission).order_by(Permission.name)
    if service_id is not None:
        statement = statement.where(Permission.service_id == service_id)
    if active is not None:
        statement = statement.where(Permission.is_active.is_(active))
    return list((await session.scalars(statement)).all())


async def get_permission(session: AsyncSession, permission_id) -> Permission:
    permission = await session.get(Permission, permission_id)
    if permission is None:
        raise LookupError("Permission not found")
    return permission


async def list_permission_roles(session: AsyncSession, permission_id) -> list[Role]:
    await get_permission(session, permission_id)
    return list(
        (
            await session.scalars(
                select(Role)
                .join(RolePermission, RolePermission.role_id == Role.id)
                .where(RolePermission.permission_id == permission_id)
                .order_by(Role.name)
            )
        ).all()
    )


def load_permission_config(path: str) -> list[tuple[str, str | None]]:
    source = read_permission_config_source(path)
    tree = ast.parse(source, filename=path)
    declarations: list[tuple[str, str | None]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        if node.func.id != "add_permission" or not node.args:
            continue
        if not isinstance(node.args[0], ast.Constant) or not isinstance(node.args[0].value, str):
            raise ValueError("Permission names must be string literals")
        description = None
        if len(node.args) > 1:
            if not isinstance(node.args[1], ast.Constant) or not isinstance(
                node.args[1].value, str
            ):
                raise ValueError("Permission descriptions must be string literals")
            description = node.args[1].value
        declarations.append((validate_permission_name(node.args[0].value), description))
    unique: dict[str, str | None] = {}
    for name, description in declarations:
        unique.setdefault(name, description)
    return list(unique.items())


async def synchronize_permissions(session: AsyncSession, service: Service) -> list[Permission]:
    declarations = await asyncio.to_thread(load_permission_config, service.permission_config_path)
    names = {name for name, _ in declarations}
    require_service_prefix(service, names)
    conflicting = await session.scalar(
        select(Permission)
        .where(Permission.name.in_(names), Permission.service_id != service.id)
        .limit(1)
    )
    if conflicting is not None:
        raise ValueError(f"Permission {conflicting.name!r} belongs to another service")
    permissions = list(
        (await session.scalars(select(Permission).where(Permission.service_id == service.id))).all()
    )
    for permission in permissions:
        if permission.name not in names:
            permission.is_active = False
    registered = await register_permissions(session, service, names)
    descriptions = dict(declarations)
    for permission in registered:
        permission.description = descriptions[permission.name]
    await session.flush()
    return registered
