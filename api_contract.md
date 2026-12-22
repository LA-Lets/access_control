# Access Control Module API Contract

This document describes the current ACM HTTP API and the reusable Python
functions exported by the project.

## Conventions

- Base URL: `/access-control`
- Content type: `application/json` for requests and responses.
- All UUIDs are serialized as strings.
- `204 No Content` responses have an empty body.
- Administrative routes require a verified Auth identity through
  `get_current_user` and the permission shown below.

- Invalid UUIDs or invalid Pydantic payloads return `422 Unprocessable Entity`.
- Missing records return `404 Not Found`.
- Business-rule violations return `400 Bad Request`.
- Failed authentication returns `401 Unauthorized`.
- Failed authorization returns `403 Forbidden`.

## Internal Auth authorization

### `POST /access-control/authorization/check`

This service-to-service endpoint checks an Auth user's ACM permission. It
requires the shared `ACM_AUTHORIZATION_TOKEN` in the
`X-ACM-Authorization-Token` header. The token must be configured in both Auth
and ACM and sent only over HTTPS.

Request:

```json
{
  "user_id": "uuid",
  "permission": "auth.users.list"
}
```

Only permissions in the `auth.*` namespace are accepted. The response is
`200 OK` with `{"allowed": true}` or `{"allowed": false}`. Invalid service
credentials return `401`; an unconfigured endpoint returns `503`.

## Response models

### `RoleRead`

```json
{
  "id": "uuid",
  "name": "Manager",
  "description": "Management role",
  "is_active": true,
  "deleted_at": null
}
```

### `PermissionRead`

```json
{
  "id": "uuid",
  "name": "tms.read.task",
  "description": "Read tasks",
  "service_id": "uuid",
  "is_active": true,
  "metadata_json": null
}
```

### `ServiceRead`

```json
{
  "id": "uuid",
  "identifier": "auth",
  "name": "Auth",
  "description": "Auth service",
  "permission_config_path": "/opt/acm/permissions/tms.py",
  "is_active": true,
  "deleted_at": null
}
```

### `UserRoleRead`

```json
{
  "user_id": "uuid",
  "role_id": "uuid",
  "assigned_at": "2026-11-02T16:00:00Z"
}
```

## Role routes

Mutating role, role-permission, and user-role routes enforce hierarchy and
self-modification safeguards (returning `403 Forbidden` on violation):

- A caller cannot modify their own `UserRole` assignment, and non-administrators
  cannot modify their own assigned role.
- `ACM Administrator` cannot be cloned.
- Non-administrators cannot create, manage, clone, or assign a role whose level
  is above their own, or raise a role above their own level.
- Only an active user holding `ACM Administrator` can manage, assign,
  or replace `ACM Administrator` (including changing `ACM Administrator`
  permissions and description) or users holding `ACM Administrator`. No caller
  can rename or delete `ACM Administrator`, and non-administrators cannot rename
  a role to `ACM Administrator`.
- Unless the caller holds `ACM Administrator` or
  `access_control.role.permission.assign_any`, the caller's active permissions
  must be a superset of every permission linked to the target/source role (and
  any existing role being replaced or removed on a user).

### `POST /access-control/roles`

Permission: `access_control.role.create`

Creates an active role. The name `ACM Administrator` is reserved, including
variations in case and spacing. A role level above the caller's own returns
`403 Forbidden`.

Request:

```json
{
  "name": "Manager",
  "description": "Management role"
}
```

Response: `201 Created`, [`RoleRead`](#roleread).

### `GET /access-control/roles`

Permission: `access_control.role.list`

Lists active roles.

Request body: none.

Response: `200 OK`, an array of [`RoleRead`](#roleread).

### `PATCH /access-control/roles/{role_id}`

Permission: `access_control.role.update`

Updates role metadata.

Request:

```json
{
  "name": "Senior Manager",
  "description": "Updated description"
}
```

Both fields are optional. A supplied `null` description clears the
description.

Response: `200 OK`, [`RoleRead`](#roleread).

### `POST /access-control/roles/{role_id}/clone`

Permission: `access_control.role.clone`

Creates a new role and copies the source role's permission assignments.

Request:

```json
{
  "name": "Manager Copy",
  "description": "Copied role"
}
```

Response: `201 Created`, [`RoleRead`](#roleread).

### `DELETE /access-control/roles/{role_id}`

Permission: `access_control.role.delete`

Soft-deletes a role. Deletion is rejected if any user is assigned to it.

Request body: none.

Response: `204 No Content`.

## Role-permission routes

### `PUT /access-control/roles/{role_id}/permissions/{permission_id}`

Permission: `access_control.role.permission.assign` or
`access_control.role.permission.assign_any`

Assigns an active permission to an active role. Repeating the request is
idempotent. Callers without `access_control.role.permission.assign_any` can only
assign permissions that they already hold via their own active role (on an
active service); attempting to assign an unheld permission returns
`403 Forbidden`.

Request body: none.

Response: `204 No Content`.

### `DELETE /access-control/roles/{role_id}/permissions/{permission_id}`

Permission: `access_control.role.permission.remove`

Removes the role-permission relationship. The permission itself is not
deleted. The role must be active, the permission must exist, and the
assignment must exist; otherwise the response is `404 Not Found`.

Request body: none.

Response: `204 No Content`.

### `GET /access-control/roles/{role_id}/permissions`

Permission: `access_control.role.permissions.list`

Lists permissions assigned to the role, including inactive permission
records. The role must exist.

Request body: none.

Response: `200 OK`, an array of [`PermissionRead`](#permissionread), or
`404 Not Found` when the role does not exist.

## User-role routes

### `PUT /access-control/users/{user_id}/role`

Permission: `access_control.user_role.assign`

Assigns or replaces the user's role. A user has at most one assignment.
The role must be active, and the path UUID must resolve to an existing active
Auth identity.

Request:

```json
{
  "user_id": "uuid",
  "role_id": "uuid"
}
```

The path `user_id` and payload `user_id` must match.

Response: `200 OK`, [`UserRoleRead`](#userroleread).

### `GET /access-control/users/{user_id}/role`

Permission: `access_control.user_role.read`

Returns the user's active role assignment.

Request body: none.

Response: `200 OK`, [`UserRoleRead`](#userroleread), or `null` when no
assignment exists.

### `DELETE /access-control/users/{user_id}/role`

Permission: `access_control.user_role.remove`

Removes the user's role association.

Request body: none.

Response: `204 No Content`.

### `GET /access-control/roles/{role_id}/users`

Permission: `access_control.role.users.list`

Lists user assignments for an active role.

Request body: none.

Response: `200 OK`, an array of [`UserRoleRead`](#userroleread).

## Permission routes

### `GET /access-control/permissions`

Permission: `access_control.permission.list`

Lists permissions. Optional query parameters:

- `service_id`: filter by owning service UUID.
- `active`: `true` or `false`, filter by permission lifecycle state.

Example:

```text
/access-control/permissions?service_id=<uuid>&active=true
```

Response: `200 OK`, an array of [`PermissionRead`](#permissionread).

### `GET /access-control/permissions/{permission_id}`

Permission: `access_control.permission.read`

Returns one permission.

Request body: none.

Response: `200 OK`, [`PermissionRead`](#permissionread).

### `GET /access-control/permissions/{permission_id}/roles`

Permission: `access_control.permission.roles.list`

Lists roles containing the permission, including inactive roles if they still
retain the relationship.

Request body: none.

Response: `200 OK`, an array of [`RoleRead`](#roleread).

Permission definitions cannot be created manually through the API. They must
come from a trusted local configuration file or the supported pinned Auth
GitHub source.

## Service routes

### `POST /access-control/services`

Permission: `access_control.service.create`

Registers a new service. An identifier that already exists, active or not, is
refused with `409 Conflict`; use the update and activation endpoints instead.
The configuration source can be either an existing `.py` file under
`PERMISSION_CONFIG_ROOT`, or a permission file in an approved GitHub repository,
for example
`https://github.com/LA-Lets/auth/blob/main/os_auth/integration/acm_permissions.py`.
For GitHub sources, ACM resolves the branch to a commit SHA during registration
and stores a pinned `raw.githubusercontent.com` URL. Only repositories in
`PERMISSION_SOURCE_ALLOWED_REPOSITORIES` and branches in
`PERMISSION_SOURCE_ALLOWED_BRANCHES` are accepted, and a commit must already be
on one of those branches.

Request:

```json
{
  "identifier": "auth",
  "name": "Auth",
  "description": "Auth service",
  "permission_config_path": "https://github.com/LA-Lets/auth/blob/main/os_auth/integration/acm_permissions.py"
}
```

Response: `201 Created`, [`ServiceRead`](#serviceread).

### `GET /access-control/services`

Permission: `access_control.service.list`

Lists active services.

Request body: none.

Response: `200 OK`, an array of [`ServiceRead`](#serviceread).

### `GET /access-control/services/{service_id}`

Permission: `access_control.service.read`

Returns one active service.

Request body: none.

Response: `200 OK`, [`ServiceRead`](#serviceread).

### `PATCH /access-control/services/{service_id}`

Permission: `access_control.service.update`

Updates service metadata and, optionally, its permission configuration source.

Request:

```json
{
  "name": "Updated TMS",
  "description": "Updated description",
  "permission_config_path": "/opt/acm/permissions/tms.py"
}
```

All fields are optional. Local paths must remain under
`PERMISSION_CONFIG_ROOT` and point to an existing Python file. Supplying the
Auth GitHub URL resolves and stores a new pinned commit source.

Response: `200 OK`, [`ServiceRead`](#serviceread).

### `PATCH /access-control/services/{service_id}/active`

Permission: `access_control.service.active.update`

Activates or deactivates a service. Deactivating a service immediately
prevents all of its permissions from authorizing requests. The
`access_control` service itself cannot be deactivated (`403 Forbidden`), because
nobody could then turn it back on.

Request:

```json
{
  "active": false
}
```

Response: `200 OK`, [`ServiceRead`](#serviceread).

### `GET /access-control/services/{service_id}/permissions`

Permission: `access_control.service.permissions.list`

Lists permissions owned by a service.

Optional query parameter:

- `active=true`: return only active permissions.
- omitted or `active=false`: return all permissions, including inactive ones.

Response: `200 OK`, an array of [`PermissionRead`](#permissionread).

### `POST /access-control/services/{service_id}/synchronize`

Permission: `access_control.service.permissions.synchronize`

Reads `add_permission("name", "description")` declarations from the local or
pinned GitHub configuration using AST parsing without executing the file. It
creates new permissions, reactivates
existing declarations, updates descriptions, and marks omitted permissions
inactive without deleting role relationships.

On the first ACM permission synchronization after upgrading from the former
area-level `*.manage` permissions, existing role grants are copied to all
corresponding route-specific permissions in the same transaction that
deactivates the old permissions and removes their obsolete role links. The
synchronization route temporarily accepts `access_control.service.manage` to
allow that upgrade.

Request body: none.

Response: `200 OK`, an array of synchronized [`PermissionRead`](#permissionread).

A file read, syntax, validation, or ownership failure rolls back the
transaction and does not intentionally deactivate existing permissions.


## Python service functions

All database service functions are asynchronous and receive an
`AsyncSession`.

### Access and authorization

```python
from app.services import (
    check_permission,
    check_permissions,
    get_role_permissions,
    require_permission,
)
```

- `check_permission(session, user_id_or_role, permission) -> bool`
  checks one active permission for a user UUID or loaded `Role`.
- `check_permissions(session, user_id, permissions, condition="ALL") -> bool`
  checks multiple permissions using `ANY` or `ALL`.
- `get_role_permissions(session, role) -> set[str]` returns active permissions
  for an active role.
- `require_permission(permission_or_permissions, condition="ALL")` returns a
  FastAPI dependency for ACM's local database-backed routes.

Example:

```python
from fastapi import Depends
from app.services import require_permission

@router.get("/reports")
async def reports(
    current_user=Depends(require_permission("tms.read.report")),
):
    return {"ok": True}
```

### Roles

```python
from app.services import (
    assign_permission,
    assign_role,
    clone_role,
    create_role,
    delete_role,
    get_user_role,
    list_role_users,
    list_roles,
    remove_permission,
    remove_role,
    update_role,
)
```

- `create_role(session, name, description=None) -> Role`
- `update_role(session, role_id, *, name=..., description=..., actor_user_id=None) -> Role`
- `clone_role(session, role_id, name, description=None, *, actor_user_id=None) -> Role`
- `delete_role(session, role_id, *, actor_user_id=None) -> None` performs a soft
  delete and rejects assigned roles.
- `list_roles(session, include_inactive=False) -> list[Role]`
- `list_role_permissions(session, role_id) -> list[Permission]`
- `assign_permission(session, role_id, permission_id, *, actor_user_id=None) -> None`
- `remove_permission(session, role_id, permission_id, *, actor_user_id=None) -> None`
- `assign_role(session, user_id, role_id, *, actor_user_id=None) -> UserRole`
  creates or replaces the user's single assignment.
- `get_user_role(session, user_id) -> UserRole | None`
- `list_role_users(session, role_id) -> list[UserRole]`
- `remove_role(session, user_id, *, actor_user_id=None) -> None`

When `actor_user_id` is supplied to mutating role/user-role functions, they
enforce self-modification, `ACM Administrator` protection, and permission
dominance checks, raising `PermissionError` if violated.

Call `session.commit()` after successful service operations when using them
outside the HTTP routes.

### Permissions and synchronization

```python
from app.services import (
    get_permission,
    list_permission_roles,
    list_permissions,
    load_permission_config,
    register_permissions,
    synchronize_permissions,
)
```

- `validate_permission_name(name) -> str` validates a normalized permission
  name.
- `load_permission_config(path) -> list[tuple[str, str | None]]` parses
  literal `add_permission` calls without executing the file.
- `register_permissions(session, service, permissions) -> list[Permission]`
  registers active permissions for the owning service.
- `synchronize_permissions(session, service) -> list[Permission]` applies
  configuration lifecycle changes.
- `list_permissions(session, service_id=None, active=None) -> list[Permission]`
  supports service and lifecycle filtering.
- `get_permission(session, permission_id) -> Permission`
- `list_permission_roles(session, permission_id) -> list[Role]`

Example synchronization:

```python
service = await get_service(session, service_id)
permissions = await synchronize_permissions(session, service)
await session.commit()
```

### Services

```python
from app.services import (
    get_service,
    list_service_permissions,
    list_services,
    register_service,
    set_service_active,
    update_service,
)
```

- `register_service(session, identifier, name, permission_config_path,
  description=None) -> Service`
- `get_service(session, service_id) -> Service` returns active services only.
- `update_service(session, service_id, name=None, description=None,
  permission_config_path=None) -> Service`
- `set_service_active(session, service_id, active) -> Service`
- `list_services(session, include_inactive=False) -> list[Service]`
- `list_service_permissions(session, service_id,
  include_inactive=True) -> list[Permission]`

## Reusable integration library

### `add_permission`

```python
from app.integration import add_permission

add_permission("tms.read.task", "Read tasks")
```

This records a service declaration for the application's configuration
module. ACM synchronization remains the authority that persists permissions.


### Auth integration

```python
from app.integration import assign_default_role, notify_user_deleted

await assign_default_role(session, user_id, default_role_id)
await notify_user_deleted(session, user_id)
```

- `assign_default_role` assigns and commits the default active role.
- `notify_user_deleted` removes and commits the user's role association.
- `AuthIntegration` documents the required `get_current_user` verified
  identity interface.

### Administrator bootstrap

Use the explicit first-install CLI from the ACM repository root:

```bash
python -m os_acm.cli.bootstrap --user-id "<verified-auth-user-uuid>"
```

The CLI requires `APP_ENV`, `ACM_DATABASE_URL`, `AUTH_DATABASE_URL`, and a
`PERMISSION_CONFIG_ROOT` containing
`os_acm/integration/acm_permissions.py`. The `os-auth` package must be
installed in the same environment. It verifies through
`AuthService.get_identity` that the explicit Auth UUID exists and is active
and verified.

On an empty ACM domain state, the CLI transactionally registers the
`access_control` service, synchronizes its four declared management
permissions, creates the Administrator role and its permission assignments,
and assigns the role to that Auth UUID. A database failure rolls back the
operation. An exact completed state for the same UUID is a no-op; partial,
conflicting, or unexpected state is refused without replacing role
assignments. This is a CLI operation, not an HTTP endpoint, and it does not
weaken normal API authorization.
