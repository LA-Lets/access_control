import asyncio
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from os_acm.model import Permission, Service
from os_acm.services.bootstrap import ACM_SERVICE_IDENTIFIER
from os_acm.services.permission_sources import resolve_permission_config_path

# One "not sent" marker for the whole app: the routes pass this same object.
from os_acm.services.roles import _UNSET


class ServiceAlreadyRegistered(ValueError):
    pass


def _trusted_path(path: str) -> str:
    return resolve_permission_config_path(path)


async def register_service(
    session: AsyncSession,
    identifier: str,
    name: str,
    permission_config_path: str,
    description: str | None = None,
) -> Service:
    """Register a new service.

    Changing or reactivating an existing one goes through update_service and
    set_service_active, which have their own permissions.
    """
    already_registered = ServiceAlreadyRegistered(f"Service {identifier!r} is already registered")
    if await session.scalar(select(Service.id).where(Service.identifier == identifier)):
        raise already_registered
    path = await asyncio.to_thread(_trusted_path, permission_config_path)
    service = Service(
        identifier=identifier,
        name=name,
        description=description,
        permission_config_path=path,
    )
    session.add(service)
    try:
        await session.flush()
    except IntegrityError as error:
        raise already_registered from error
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
        service.permission_config_path = await asyncio.to_thread(
            _trusted_path, permission_config_path
        )
    await session.flush()
    return service


async def set_service_active(session: AsyncSession, service_id: UUID, active: bool) -> Service:
    service = await session.get(Service, service_id)
    if service is None:
        raise LookupError("Service not found")
    if not active and service.identifier == ACM_SERVICE_IDENTIFIER:
        # Its permissions are the ones needed to turn it back on.
        raise PermissionError("The access control service cannot be deactivated")
    service.is_active = active
    service.deleted_at = None if active else datetime.now(UTC)
    await session.flush()
    return service


async def list_service_permissions(
    session: AsyncSession, service_id: UUID, include_inactive: bool = True
) -> list[Permission]:
    service = await session.get(Service, service_id)
    if service is None:
        raise LookupError("Service not found")
    statement = (
        select(Permission).where(Permission.service_id == service_id).order_by(Permission.name)
    )
    if not include_inactive:
        statement = statement.where(Permission.is_active.is_(True))
    return list((await session.scalars(statement)).all())


async def list_services(
    session: AsyncSession,
    include_inactive: bool = False,
    *,
    active: bool | None = None,
) -> list[Service]:
    statement = select(Service).order_by(Service.identifier)
    if active is not None:
        statement = statement.where(Service.is_active.is_(active))
    elif not include_inactive:
        statement = statement.where(Service.is_active.is_(True))
    return list((await session.scalars(statement)).all())
