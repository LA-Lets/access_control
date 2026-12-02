from pathlib import Path
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from os_acm.core.config import settings
from os_acm.model import Permission, Service

_UNSET = object()


def _trusted_path(path: str) -> str:
    candidate = Path(path).expanduser().resolve()
    root = Path(settings.permission_config_root).expanduser().resolve()
    if root not in candidate.parents and candidate != root:
        raise ValueError("Permission configuration path is outside the trusted root")
    if candidate.suffix != ".py" or not candidate.is_file():
        raise ValueError("Permission configuration path must be an existing Python file")
    return str(candidate)


async def register_service_with_status(
    session: AsyncSession,
    identifier: str,
    name: str,
    permission_config_path: str,
    description: str | None = None,
) -> tuple[Service, bool]:
    path = _trusted_path(permission_config_path)
    service = await session.scalar(select(Service).where(Service.identifier == identifier))
    created = service is None
    if service is None:
        service = Service(
            identifier=identifier,
            name=name,
            description=description,
            permission_config_path=path,
        )
        session.add(service)
    else:
        service.name = name
        service.description = description
        service.permission_config_path = path
        service.is_active = True
        service.deleted_at = None
    await session.flush()
    return service, created


async def register_service(
    session: AsyncSession,
    identifier: str,
    name: str,
    permission_config_path: str,
    description: str | None = None,
) -> Service:
    service, _ = await register_service_with_status(
        session, identifier, name, permission_config_path, description
    )
    return service


async def get_service(session: AsyncSession, service_id: UUID) -> Service:
    service = await session.get(Service, service_id)
    if service is None or not service.is_active:
        raise LookupError("Active service not found")
    return service


async def update_service(
    session: AsyncSession,
    service_id: UUID,
    *,
    name: str | None | object = _UNSET,
    description: str | None | object = _UNSET,
    permission_config_path: str | None | object = _UNSET,
) -> Service:
    service = await get_service(session, service_id)
    if name is not _UNSET:
        if name is None:
            raise ValueError("Service name cannot be empty")
        service.name = name
    if description is not _UNSET:
        service.description = description
    if permission_config_path is not _UNSET:
        if permission_config_path is None:
            raise ValueError("Permission configuration path cannot be empty")
        service.permission_config_path = _trusted_path(permission_config_path)
    await session.flush()
    return service


async def set_service_active(
    session: AsyncSession, service_id: UUID, active: bool
) -> Service:
    service = await session.get(Service, service_id)
    if service is None:
        raise LookupError("Service not found")
    service.is_active = active
    service.deleted_at = None if active else datetime.now(timezone.utc)
    await session.flush()
    return service


async def list_service_permissions(
    session: AsyncSession, service_id: UUID, include_inactive: bool = True
) -> list[Permission]:
    service = await session.get(Service, service_id)
    if service is None:
        raise LookupError("Service not found")
    statement = select(Permission).where(Permission.service_id == service_id).order_by(Permission.name)
    if not include_inactive:
        statement = statement.where(Permission.is_active.is_(True))
    return list((await session.scalars(statement)).all())


async def list_services(session: AsyncSession, include_inactive: bool = False) -> list[Service]:
    statement = select(Service).order_by(Service.identifier)
    if not include_inactive:
        statement = statement.where(Service.is_active.is_(True))
    return list((await session.scalars(statement)).all())
