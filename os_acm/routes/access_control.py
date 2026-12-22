import hmac
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from os_acm.core.config import settings
from os_acm.core.database import get_db
from os_acm.schema import (
    AuthorizationCheckRequest,
    AuthorizationCheckResponse,
    MyRoleRead,
    PermissionRead,
    RoleCreate,
    RoleRead,
    RoleUpdate,
    ServiceActiveUpdate,
    ServiceCreate,
    ServiceRead,
    ServiceUpdate,
    UserRoleAssignment,
    UserRoleRead,
)
from os_acm.services.access import (
    check_permissions,
    get_current_user,
    get_my_role_summary,
    require_active_auth_identity,
    require_permission,
)
from os_acm.services.bootstrap import (
    ACM_SERVICE_IDENTIFIER,
    migrate_legacy_acm_permission_grants,
)
from os_acm.services.permission_sources import PermissionConfigSourceUnavailable
from os_acm.services.permissions import (
    get_permission,
    list_permission_roles,
    list_permissions,
    synchronize_permissions,
)
from os_acm.services.roles import (
    ROLE_PERMISSION_ASSIGN_ANY_PERMISSION,
    assign_permission,
    assign_role,
    clone_role,
    create_role,
    delete_role,
    get_user_role,
    list_role_permissions,
    list_role_users,
    list_roles,
    remove_permission,
    remove_role,
    update_role,
)
from os_acm.services.services import (
    ServiceAlreadyRegistered,
    get_service,
    list_service_permissions,
    list_services,
    register_service,
    set_service_active,
    update_service,
)

router = APIRouter(prefix="/access-control", tags=["access-control"])
ROLE_CREATE_PERMISSION = "access_control.role.create"
ROLE_LIST_PERMISSION = "access_control.role.list"
ROLE_UPDATE_PERMISSION = "access_control.role.update"
ROLE_CLONE_PERMISSION = "access_control.role.clone"
ROLE_DELETE_PERMISSION = "access_control.role.delete"
ROLE_PERMISSION_ASSIGN_PERMISSION = "access_control.role.permission.assign"
ROLE_PERMISSION_REMOVE_PERMISSION = "access_control.role.permission.remove"
ROLE_PERMISSIONS_LIST_PERMISSION = "access_control.role.permissions.list"
PERMISSION_LIST_PERMISSION = "access_control.permission.list"
PERMISSION_READ_PERMISSION = "access_control.permission.read"
PERMISSION_ROLES_LIST_PERMISSION = "access_control.permission.roles.list"
SERVICE_CREATE_PERMISSION = "access_control.service.create"
SERVICE_LIST_PERMISSION = "access_control.service.list"
SERVICE_READ_PERMISSION = "access_control.service.read"
SERVICE_UPDATE_PERMISSION = "access_control.service.update"
SERVICE_ACTIVE_UPDATE_PERMISSION = "access_control.service.active.update"
SERVICE_PERMISSIONS_LIST_PERMISSION = "access_control.service.permissions.list"
SERVICE_PERMISSIONS_SYNCHRONIZE_PERMISSION = "access_control.service.permissions.synchronize"
LEGACY_SERVICE_MANAGE_PERMISSION = "access_control.service.manage"
USER_ROLE_ASSIGN_PERMISSION = "access_control.user_role.assign"
USER_ROLE_READ_PERMISSION = "access_control.user_role.read"
USER_ROLE_REMOVE_PERMISSION = "access_control.user_role.remove"
ROLE_USERS_LIST_PERMISSION = "access_control.role.users.list"
AUTH_PERMISSION_CHECK_PREFIX = "auth."
from os_acm.services.roles import _UNSET


def _field_or_unset(payload, field_name: str):
    return getattr(payload, field_name) if field_name in payload.model_fields_set else _UNSET


@router.post(
    "/authorization/check",
    response_model=AuthorizationCheckResponse,
)
async def authorization_check_route(
    payload: AuthorizationCheckRequest,
    session: AsyncSession = Depends(get_db),
    service_token: str | None = Header(
        default=None,
        alias="X-ACM-Authorization-Token",
    ),
) -> AuthorizationCheckResponse:
    expected_token = settings.authorization_token
    if expected_token is None or not expected_token.get_secret_value():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authorization service credentials are not configured",
        )

    expected_secret = expected_token.get_secret_value().encode("utf-8")
    supplied_secret = (service_token or "").encode("utf-8")
    if not service_token or not hmac.compare_digest(supplied_secret, expected_secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid service credentials",
        )

    if not payload.permission.startswith(AUTH_PERMISSION_CHECK_PREFIX):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Only Auth permissions can be checked by this endpoint",
        )

    allowed = await check_permissions(
        session,
        payload.user_id,
        [payload.permission],
        "ALL",
    )
    return AuthorizationCheckResponse(allowed=allowed)


def _error_response(error: LookupError | ValueError | PermissionError) -> HTTPException:
    if isinstance(error, PermissionError):
        code = status.HTTP_403_FORBIDDEN
    elif isinstance(error, LookupError):
        code = status.HTTP_404_NOT_FOUND
    elif isinstance(error, ServiceAlreadyRegistered):
        code = status.HTTP_409_CONFLICT
    else:
        code = status.HTTP_400_BAD_REQUEST
    return HTTPException(status_code=code, detail=str(error))


def _actor_user_id(current_user: object) -> UUID:
    user_id = getattr(current_user, "user_id", None) or getattr(current_user, "id", None)
    if not isinstance(user_id, UUID):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authenticated user",
        )
    return user_id


@router.post("/roles", response_model=RoleRead, status_code=status.HTTP_201_CREATED)
async def create_role_route(
    payload: RoleCreate,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permission(ROLE_CREATE_PERMISSION)),
) -> RoleRead:
    actor_user_id = _actor_user_id(current_user)
    try:
        role = await create_role(
            session,
            payload.name,
            payload.description,
            level=payload.level,
            actor_user_id=actor_user_id,
        )
        await session.commit()
        return role
    except (LookupError, ValueError, PermissionError) as error:
        await session.rollback()
        raise _error_response(error) from error


@router.get("/roles", response_model=list[RoleRead])
async def list_roles_route(
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(ROLE_LIST_PERMISSION)),
) -> list[RoleRead]:
    return await list_roles(session)


@router.get("/permissions", response_model=list[PermissionRead])
async def list_permissions_route(
    service_id: UUID | None = Query(default=None),
    active: bool | None = Query(default=None),
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(PERMISSION_LIST_PERMISSION)),
) -> list[PermissionRead]:
    return await list_permissions(session, service_id=service_id, active=active)


@router.get("/permissions/{permission_id}", response_model=PermissionRead)
async def get_permission_route(
    permission_id: UUID,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(PERMISSION_READ_PERMISSION)),
) -> PermissionRead:
    try:
        return await get_permission(session, permission_id)
    except LookupError as error:
        raise _error_response(error) from error


@router.get("/permissions/{permission_id}/roles", response_model=list[RoleRead])
async def permission_roles_route(
    permission_id: UUID,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(PERMISSION_ROLES_LIST_PERMISSION)),
) -> list[RoleRead]:
    try:
        return await list_permission_roles(session, permission_id)
    except LookupError as error:
        raise _error_response(error) from error


@router.post("/services", response_model=ServiceRead, status_code=status.HTTP_201_CREATED)
async def register_service_route(
    payload: ServiceCreate,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(SERVICE_CREATE_PERMISSION)),
) -> ServiceRead:
    try:
        service = await register_service(
            session,
            payload.identifier,
            payload.name,
            payload.permission_config_path,
            payload.description,
        )
        await session.commit()
        return service
    except (LookupError, ValueError) as error:
        await session.rollback()
        raise _error_response(error) from error
    except PermissionConfigSourceUnavailable as error:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Permission configuration source is unavailable.",
        ) from error


@router.get("/services", response_model=list[ServiceRead])
async def list_services_route(
    active: bool | None = Query(default=None),
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(SERVICE_LIST_PERMISSION)),
) -> list[ServiceRead]:
    return await list_services(session, include_inactive=True, active=active)


@router.get("/services/{service_id}", response_model=ServiceRead)
async def get_service_route(
    service_id: UUID,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(SERVICE_READ_PERMISSION)),
) -> ServiceRead:
    try:
        return await get_service(session, service_id)
    except LookupError as error:
        raise _error_response(error) from error


@router.patch("/services/{service_id}", response_model=ServiceRead)
async def update_service_route(
    service_id: UUID,
    payload: ServiceUpdate,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(SERVICE_UPDATE_PERMISSION)),
) -> ServiceRead:
    try:
        service = await update_service(
            session,
            service_id,
            name=_field_or_unset(payload, "name"),
            description=_field_or_unset(payload, "description"),
            permission_config_path=_field_or_unset(payload, "permission_config_path"),
        )
        await session.commit()
        return service
    except (LookupError, ValueError) as error:
        await session.rollback()
        raise _error_response(error) from error
    except PermissionConfigSourceUnavailable as error:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Permission configuration source is unavailable.",
        ) from error


@router.patch("/services/{service_id}/active", response_model=ServiceRead)
async def set_service_active_route(
    service_id: UUID,
    payload: ServiceActiveUpdate,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(SERVICE_ACTIVE_UPDATE_PERMISSION)),
) -> ServiceRead:
    try:
        service = await set_service_active(session, service_id, payload.active)
        await session.commit()
        return service
    except (LookupError, PermissionError) as error:
        await session.rollback()
        raise _error_response(error) from error


@router.get("/services/{service_id}/permissions", response_model=list[PermissionRead])
async def service_permissions_route(
    service_id: UUID,
    active: bool | None = Query(default=None),
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(SERVICE_PERMISSIONS_LIST_PERMISSION)),
) -> list[PermissionRead]:
    try:
        permissions = await list_service_permissions(session, service_id, include_inactive=True)
        if active is not None:
            permissions = [
                permission for permission in permissions if permission.is_active is active
            ]
        return permissions
    except LookupError as error:
        raise _error_response(error) from error


@router.post("/services/{service_id}/synchronize", response_model=list[PermissionRead])
async def synchronize_service_route(
    service_id: UUID,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(
        require_permission(
            [
                SERVICE_PERMISSIONS_SYNCHRONIZE_PERMISSION,
                LEGACY_SERVICE_MANAGE_PERMISSION,
            ],
            condition="ANY",
        )
    ),
) -> list[PermissionRead]:
    try:
        service = await get_service(session, service_id)
        permissions = await synchronize_permissions(session, service)
        if service.identifier == ACM_SERVICE_IDENTIFIER:
            await migrate_legacy_acm_permission_grants(session, service)
        await session.commit()
        return permissions
    except PermissionConfigSourceUnavailable as error:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Permission configuration source is unavailable.",
        ) from error
    except (LookupError, ValueError, OSError, SyntaxError) as error:
        await session.rollback()
        raise _error_response(
            error if isinstance(error, (LookupError, ValueError)) else ValueError(str(error))
        ) from error


@router.get("/users/me/role", response_model=MyRoleRead)
async def get_my_role_route(
    response: Response,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(get_current_user),
) -> MyRoleRead:
    """Return the authenticated caller's own active role and permission names."""
    response.headers["Cache-Control"] = "no-store"
    user_id = _actor_user_id(current_user)
    summary = await get_my_role_summary(session, user_id)
    return MyRoleRead(**summary)


@router.put("/users/{user_id}/role", response_model=UserRoleRead)
async def assign_user_role_route(
    user_id: UUID,
    payload: UserRoleAssignment,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(USER_ROLE_ASSIGN_PERMISSION)),
) -> UserRoleRead:
    if user_id != payload.user_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="User IDs do not match")
    actor_user_id = _actor_user_id(_current_user)
    try:
        await require_active_auth_identity(user_id)
        assignment = await assign_role(
            session,
            user_id,
            payload.role_id,
            actor_user_id=actor_user_id,
        )
        await session.commit()
        return assignment
    except (LookupError, PermissionError) as error:
        await session.rollback()
        raise _error_response(error) from error


@router.get("/users/{user_id}/role", response_model=UserRoleRead | None)
async def get_user_role_route(
    user_id: UUID,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(USER_ROLE_READ_PERMISSION)),
) -> UserRoleRead | None:
    return await get_user_role(session, user_id)


@router.delete("/users/{user_id}/role", status_code=status.HTTP_204_NO_CONTENT)
async def remove_user_role_route(
    user_id: UUID,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(USER_ROLE_REMOVE_PERMISSION)),
) -> None:
    actor_user_id = _actor_user_id(_current_user)
    try:
        await remove_role(session, user_id, actor_user_id=actor_user_id)
        await session.commit()
    except PermissionError as error:
        await session.rollback()
        raise _error_response(error) from error


@router.get("/roles/{role_id}/users", response_model=list[UserRoleRead])
async def role_users_route(
    role_id: UUID,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(ROLE_USERS_LIST_PERMISSION)),
) -> list[UserRoleRead]:
    try:
        return await list_role_users(session, role_id)
    except LookupError as error:
        raise _error_response(error) from error


@router.put("/roles/{role_id}/permissions/{permission_id}", status_code=status.HTTP_204_NO_CONTENT)
async def assign_permission_route(
    role_id: UUID,
    permission_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(
        require_permission(
            [
                ROLE_PERMISSION_ASSIGN_PERMISSION,
                ROLE_PERMISSION_ASSIGN_ANY_PERMISSION,
            ],
            condition="ANY",
        )
    ),
) -> None:
    actor_user_id = _actor_user_id(current_user)
    try:
        await assign_permission(
            session,
            role_id,
            permission_id,
            actor_user_id=actor_user_id,
        )
        await session.commit()
    except (LookupError, ValueError, PermissionError) as error:
        await session.rollback()
        raise _error_response(error) from error


@router.delete(
    "/roles/{role_id}/permissions/{permission_id}", status_code=status.HTTP_204_NO_CONTENT
)
async def remove_permission_route(
    role_id: UUID,
    permission_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permission(ROLE_PERMISSION_REMOVE_PERMISSION)),
) -> None:
    actor_user_id = _actor_user_id(current_user)
    try:
        await remove_permission(
            session,
            role_id,
            permission_id,
            actor_user_id=actor_user_id,
        )
        await session.commit()
    except (LookupError, PermissionError) as error:
        await session.rollback()
        raise _error_response(error) from error


@router.get("/roles/{role_id}/permissions", response_model=list[PermissionRead])
async def role_permissions_route(
    role_id: UUID,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(ROLE_PERMISSIONS_LIST_PERMISSION)),
) -> list[PermissionRead]:
    try:
        return await list_role_permissions(session, role_id)
    except LookupError as error:
        raise _error_response(error) from error


@router.patch("/roles/{role_id}", response_model=RoleRead)
async def update_role_route(
    role_id: UUID,
    payload: RoleUpdate,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permission(ROLE_UPDATE_PERMISSION)),
) -> RoleRead:
    actor_user_id = _actor_user_id(current_user)
    try:
        kwargs = {
            "name": _field_or_unset(payload, "name"),
            "description": _field_or_unset(payload, "description"),
            "actor_user_id": actor_user_id,
        }
        if "level" in payload.model_fields_set:
            kwargs["level"] = payload.level
        role = await update_role(session, role_id, **kwargs)
        await session.commit()
        return role
    except (LookupError, ValueError, PermissionError) as error:
        await session.rollback()
        raise _error_response(error) from error


@router.post("/roles/{role_id}/clone", response_model=RoleRead, status_code=status.HTTP_201_CREATED)
async def clone_role_route(
    role_id: UUID,
    payload: RoleCreate,
    session: AsyncSession = Depends(get_db),
    _current_user=Depends(require_permission(ROLE_CLONE_PERMISSION)),
) -> RoleRead:
    actor_user_id = _actor_user_id(_current_user)
    try:
        role = await clone_role(
            session,
            role_id,
            payload.name,
            payload.description,
            actor_user_id=actor_user_id,
        )
        await session.commit()
        return role
    except (LookupError, ValueError, PermissionError) as error:
        await session.rollback()
        raise _error_response(error) from error


@router.delete("/roles/{role_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_role_route(
    role_id: UUID,
    session: AsyncSession = Depends(get_db),
    current_user=Depends(require_permission(ROLE_DELETE_PERMISSION)),
) -> None:
    actor_user_id = _actor_user_id(current_user)
    try:
        await delete_role(session, role_id, actor_user_id=actor_user_id)
        await session.commit()
    except (LookupError, ValueError, PermissionError) as error:
        await session.rollback()
        raise _error_response(error) from error
