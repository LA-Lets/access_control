# Access Control Module (ACM)

ACM is a centralized authorization service for multiple FastAPI applications,
such as OMS, TMS.

ACM stores:

- Registered services.
- Service-owned permissions.
- Roles.
- Role-permission assignments.
- The single role assigned to each `user_id`.

ACM does **not** store user profiles, passwords, access tokens, or refresh
tokens. A separate Auth module verifies users and supplies the trusted
`user_id`.

The complete route and function reference is in
[`api_contract.md`](./api_contract.md).

## 1. Prerequisites

Install the following before starting:

1. Python 3.11 or newer.
2. PostgreSQL 13 or newer.
3. Git.
4. A PostgreSQL database and user that ACM can use.

The project uses:

- FastAPI.
- SQLAlchemy async.
- PostgreSQL with `asyncpg`.
- Alembic migrations.
- Pydantic settings.
- Pytest and `pytest-asyncio`.

## 2. Download and install ACM

ACM requires the sibling `auth` project as a runtime dependency. In the shared
workspace, keep `auth` and `access_control` as sibling directories and install
Auth first. The server extra provides Uvicorn for the standalone API; the test
extra is only needed for development. Do not substitute an unpublished package
index install for the local Auth checkout.

From the shared workspace root, with `auth` already checked out as a sibling:

```bash
git clone <repository-url> access_control
cd access_control
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ../auth
python -m pip install -e '.[test,server]'
```

On Windows PowerShell, activate the environment with:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ..\auth
python -m pip install -e ".[test,server]"
```

For a server-only install, use `.[server]` instead of `.[test,server]`.

## 3. Create the database

Create a dedicated PostgreSQL database and user for ACM. Do not share the TMS
or Auth database. For example, using `psql` as a PostgreSQL administrator:

```sql
CREATE USER acm_user WITH PASSWORD 'replace-with-a-long-random-password';
CREATE DATABASE access_control OWNER acm_user;
```

Do not commit the password or any other secret to Git.

## 4. Configure environment variables

Set these variables before running ACM:

```bash
export ACM_DATABASE_URL='postgresql+asyncpg://acm_user:password@localhost:5432/access_control'
export ACM_AUTHORIZATION_TOKEN='<shared-random-service-secret>'
export PERMISSION_CONFIG_ROOT='/absolute/path/to/trusted-permission-files'
```

Set `APP_ENV` explicitly to `development`, `test`, or `production` before
starting ACM. Production must use a configured remote PostgreSQL database;
SQLite is restricted to isolated development/test use. ACM does not
automatically assign a role from `DEFAULT_ROLE_ID`; callers must explicitly
choose and pass an active role UUID to `assign_default_role`. There is no
implicit role fallback.

### Variable reference

| Variable | Required | Purpose |
|---|---:|---|
| `APP_ENV` | Yes | Must be `development`, `test`, or `production`; no implicit environment is assumed. |
| `ACM_DATABASE_URL` | Yes | ACM-only async PostgreSQL connection string. It must start with `postgresql+asyncpg://`; ACM does not read or fall back to `DATABASE_URL`. |
| `ACM_AUTHORIZATION_TOKEN` | Yes for Auth HTTP authorization | Shared secret accepted by ACM's internal Auth authorization endpoint. Configure the same secret in Auth; keep it in the production secret manager. |
| `PERMISSION_CONFIG_ROOT` | Yes for service registration | Directory containing trusted service permission files. |

For local development, create a `.env` file in the project directory:

```dotenv
APP_ENV=development
ACM_DATABASE_URL=postgresql+asyncpg://acm_user:your-local-password@localhost:5432/access_control
ACM_AUTHORIZATION_TOKEN=replace-with-a-long-random-shared-secret
PERMISSION_CONFIG_ROOT=/absolute/path/to/trusted-permission-files
```

Keep `.env` out of source control. Use `.env.example` as a safe template and a
secret manager in production.

## 5. Run the database migration

With the virtual environment and variables configured:

```bash
alembic upgrade head
```

This creates:

- `services`
- `permissions`
- `roles`
- `role_permissions`
- `user_roles`

To inspect the current migration:

```bash
alembic current
```

To revert the ACM migration during local development:

```bash
alembic downgrade base
```

Never run `downgrade base` against production unless the data-loss impact has
been explicitly reviewed.

## 6. Start the ACM API

Run the application with Uvicorn:

```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open the generated documentation:

- Swagger UI: `http://localhost:8000/docs`
- OpenAPI JSON: `http://localhost:8000/openapi.json`

The API prefix is:

```text
/access-control
```

## 7. Understand authentication before using admin routes

ACM does not implement login. Its `get_current_user` dependency validates the
bearer token through Auth's public `AuthService.verify_access_token()` API,
then resolves the token subject through `AuthService.get_identity()`. Invalid
or expired tokens, malformed subjects, and missing, inactive, or unverified
identities return `401 Unauthorized`. The dependency returns a `CurrentUser`
whose `id` and `user_id` are the canonical Auth UUID; it never trusts a
client-supplied `user_id`.

Auth uses synchronous SQLAlchemy while ACM uses asynchronous SQLAlchemy. ACM
runs Auth token and identity operations in a worker thread and creates and
closes the Auth session there. ACM permission checks continue using ACM's
separate asynchronous session and database. Configure `AUTH_DATABASE_URL`,
`ACM_DATABASE_URL`, and shared environment settings before importing either
package. Auth tokens contain identity claims only; ACM remains the authority
for role and permission decisions.

Every administrative route is protected by ACM permissions. This prevents the
Admin Panel from bypassing ACM RBAC.

## 8. Register ACM's own permissions

ACM must manage itself using the same RBAC mechanism as other services. Its
permission declarations are in
[`os_acm/integration/acm_permissions.py`](./os_acm/integration/acm_permissions.py):

```python
add_permission("access_control.role.create", "Create ACM roles")
add_permission("access_control.role.list", "List ACM roles")
add_permission("access_control.role.update", "Update ACM role metadata")
add_permission("access_control.role.clone", "Clone ACM roles")
add_permission("access_control.role.delete", "Delete ACM roles")
add_permission("access_control.role.permission.assign", "Assign permissions to ACM roles")
add_permission("access_control.role.permission.assign_any", "Assign any active permission to ACM roles")
add_permission("access_control.role.permission.remove", "Remove permissions from ACM roles")
add_permission("access_control.role.permissions.list", "List permissions assigned to an ACM role")
add_permission("access_control.permission.list", "List ACM permissions")
add_permission("access_control.permission.read", "Read an ACM permission")
add_permission("access_control.permission.roles.list", "List roles containing an ACM permission")
add_permission("access_control.service.create", "Register ACM services")
add_permission("access_control.service.list", "List ACM services")
add_permission("access_control.service.read", "Read an ACM service")
add_permission("access_control.service.update", "Update ACM service metadata")
add_permission("access_control.service.active.update", "Activate or deactivate ACM services")
add_permission("access_control.service.permissions.list", "List permissions owned by an ACM service")
add_permission("access_control.service.permissions.synchronize", "Synchronize permissions for an ACM service")
add_permission("access_control.user_role.assign", "Assign an ACM role to a user")
add_permission("access_control.user_role.read", "Read a user's ACM role")
add_permission("access_control.user_role.remove", "Remove a user's ACM role")
add_permission("access_control.role.users.list", "List users assigned to an ACM role")
```

The first-install CLI below registers this file as the `access_control` service
and synchronizes these route-specific declarations. The file must be inside
`PERMISSION_CONFIG_ROOT`.

Each ACM endpoint has its own permission. During the first synchronization
after upgrading, grants on the former broad `*.manage` permissions are copied
to the corresponding route-specific permissions in the same transaction that
deactivates the old permissions and removes their obsolete role links. The
service-synchronization route temporarily accepts the legacy
`access_control.service.manage` grant so an existing administrator can perform
this upgrade. Remove route-specific grants from roles as needed to apply least
privilege after synchronization.

The service registration payload is:

```json
{
  "identifier": "access_control",
  "name": "Access Control Module",
  "description": "ACM internal permissions",
  "permission_config_path": "/absolute/path/to/os_acm/integration/acm_permissions.py"
}
```

Then synchronize it:

```text
POST /access-control/services/{service_id}/synchronize
```

Permission files are parsed with Python AST. ACM does not execute uploaded
files or accept arbitrary paths.

## 9. Bootstrap the first administrator

The explicit CLI is the supported first-install path; it does not add or
bypass authorization on any HTTP route. Before running either option:

1. Apply ACM's migration with `alembic upgrade head`.
2. Ensure the sibling Auth package is installed in the same Python environment
   as described in Section 2.
3. Configure `APP_ENV`, the ACM-only `ACM_DATABASE_URL`, the Auth-only
   `AUTH_DATABASE_URL`, and `PERMISSION_CONFIG_ROOT` in the process environment.
   The permission root must contain
   `os_acm/integration/acm_permissions.py`. Keep both URLs pointed at their
   intended separate databases; neither module falls back to the other's URL.
   Auth's configuration also requires its production signing keys and
   `OTP_SECRET` when `APP_ENV=production`. Auth's email OTP delivery must be
   configured and available.
4. Confirm ACM has no services, permissions, roles, role-permission rows, or
   user-role assignments. The CLI refuses partial or unexpected state.

### Create the requested initial `admin` account

For a genuinely fresh Auth and ACM installation, run from the ACM repository
root:

```bash
os-acm-bootstrap-admin --create-default-admin
```

This is an explicit one-time command, never an application-startup action. It
creates the Auth account `admin` / `divyanjaykar@gmail.com` only if that email
does not already exist. It prompts twice for an initial password without
echoing or storing it, sends the normal Auth email OTP, and requires that
six-digit code before continuing. Auth records the account as verified only
after the normal OTP verification succeeds. The command then assigns the ACM
Administrator role. If email delivery or OTP verification fails, the account
remains unverified and ACM permissions are not assigned; use Auth's existing
resend/verification flow before retrying. If ACM bootstrap fails after email
verification, the CLI prints the Auth UUID so an operator can retry the
existing-user path after reviewing ACM state.

The initial Auth account is committed separately from ACM because the modules
use separate databases. The CLI checks ACM is empty before it creates the
Auth account and checks again during the locked ACM bootstrap; a concurrent
change can therefore leave a verified Auth account without an ACM role. That
account is not deleted automatically.

### Assign an existing verified Auth account

For a user who already has an active, verified Auth identity, obtain its UUID
from a trusted Auth-owned source and run:

```bash
python -m os_acm.cli.bootstrap --user-id "<VERIFIED_AUTH_USER_UUID>"
```

The installed console-script equivalent is:

```bash
os-acm-bootstrap-admin --user-id "<VERIFIED_AUTH_USER_UUID>"
```

Both CLI modes verify the active, verified Auth identity through
`AuthService.get_identity`, then transactionally register the
`access_control` service, synchronize its four declared ACM management
permissions, and assign the Administrator role to that UUID. This means all
four permissions declared by ACM itself; application-specific permissions
such as TMS permissions must be registered and assigned separately. The ACM
operation commits as a unit or rolls back on failure. Auth verification and
ACM bootstrap use separate databases and cannot be one atomic transaction;
the Auth identity could change after verification and before the ACM
transaction commits.

An exact completed state for the same UUID is reported as already initialized
without changing ACM rows. The rerun still acquires exclusive table locks
while checking state, and may briefly block concurrent ACM writes. Any
partial, conflicting, or unexpected ACM state is refused; the command never
replaces an existing role assignment.

Do not use an unverified, inactive, synthetic, or arbitrary user's UUID. The
default-admin option is intentionally available only through this explicit
CLI; it does not create accounts or grant roles during application startup.

## 10. Add a new service

Assume you are integrating TMS.

### Step 10.1: Create a trusted permission file

Create `tms_permissions.py` inside `PERMISSION_CONFIG_ROOT`, or use the
supported Auth GitHub permission source:
`https://github.com/LA-Lets/auth/blob/main/os_auth/integration/acm_permissions.py`.
When registering that URL, ACM resolves `main` to a commit SHA and stores the
pinned source. To use a newer commit later, register/update the service with
the branch URL again before synchronizing.

```python
from app.integration import add_permission

add_permission("tms.read.task", "Read tasks")
add_permission("tms.create.task", "Create tasks")
add_permission("tms.update.task", "Update tasks")
add_permission("tms.delete.task", "Delete tasks")
```

Permission names must be lowercase and structured. The declaration file is
the source of truth; do not insert permissions directly into PostgreSQL.

### Step 10.2: Register the service

Send the following request using an administrator identity with
`access_control.service.create`:

```bash
curl -X POST http://localhost:8000/access-control/services \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <verified-user-token>' \
  -d '{
    "identifier": "tms",
    "name": "Task Management System",
    "description": "TMS permissions",
    "permission_config_path": "/absolute/path/to/tms_permissions.py"
  }'
```

Save the returned service `id`.

### Step 10.3: Synchronize permissions

```bash
curl -X POST \
  http://localhost:8000/access-control/services/<service-id>/synchronize \
  -H 'Authorization: Bearer <verified-user-token>'
```

Synchronization:

- Creates new permissions.
- Reactivates previously inactive permissions.
- Updates descriptions.
- Marks removed declarations inactive.
- Preserves role-permission rows.
- Does not execute the configuration file.

If loading or validation fails, the transaction is rolled back and existing
permission state is not intentionally deactivated.

### Step 10.4: Create a role

```bash
curl -X POST http://localhost:8000/access-control/roles \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <verified-user-token>' \
  -d '{
    "name": "TMS Manager",
    "description": "Can manage TMS tasks"
  }'
```

Save the returned role `id`.

### Step 10.5: Assign permissions to the role

Find permission IDs:

```bash
curl http://localhost:8000/access-control/permissions \
  -H 'Authorization: Bearer <verified-user-token>'
```

Assign one:

```bash
curl -X PUT \
  http://localhost:8000/access-control/roles/<role-id>/permissions/<permission-id> \
  -H 'Authorization: Bearer <verified-user-token>'
```

Repeat for every permission required by the role.

### Step 10.6: Assign the role to a user

```bash
curl -X PUT http://localhost:8000/access-control/users/<user-id>/role \
  -H 'Content-Type: application/json' \
  -H 'Authorization: Bearer <verified-user-token>' \
  -d '{
    "user_id": "<user-id>",
    "role_id": "<role-id>"
  }'
```

A user has exactly one active role assignment. Calling this endpoint again
changes the existing assignment.

## 11. Protect a FastAPI endpoint in another application

Use the local integration dependency directly:

```python
from os_acm.integration import require_permission
```

Use ACM's Auth-backed verified identity dependency:

```python
from fastapi import APIRouter, Depends
from os_acm.services.access import get_current_user

router = APIRouter()


@router.get("/tasks")
async def get_tasks(
    user=Depends(
        require_permission(
            "tms.read.task",
            current_user=get_current_user,
        )
    ),
):
    return {"user_id": str(user.id), "tasks": []}
```

For multiple permissions, use `ANY` or `ALL`:

```python
@router.post("/tasks")
async def create_task(
    user=Depends(
        require_permission(
            ["tms.create.task", "tms.update.task"],
            condition="ANY",
            current_user=get_current_user,
        )
    ),
):
    return {"created": True}
```

The dependency checks permissions through ACM's async database session; Auth
identity lookups use Auth's separate synchronous database session.

When adapting a TMS user object, ACM resolves `auth_user_id` first, then
`user_id`, then a UUID-valued `id`. UUID strings are parsed to UUID objects;
integer IDs are never accepted as ACM identities. A user without a valid UUID
identity receives `401 Unauthorized`.

## 12. Integrate with Auth

Auth owns registration, login, tokens, and user identity.

When Auth registers a user, assign the default role:

```python
from app.integration import assign_default_role

await assign_default_role(session, user_id, default_role_id)
```

When Auth deletes a user:

```python
from app.integration import notify_user_deleted

await notify_user_deleted(session, user_id)
```

When Auth deletes a user, call `notify_user_deleted` in-process:


## 13. Manage services and permissions

Useful administration routes:

| Operation | Route |
|---|---|
| List services | `GET /access-control/services` |
| Get service | `GET /access-control/services/{service_id}` |
| Update service | `PATCH /access-control/services/{service_id}` |
| Activate/deactivate service | `PATCH /access-control/services/{service_id}/active` |
| List service permissions | `GET /access-control/services/{service_id}/permissions` |
| Synchronize service | `POST /access-control/services/{service_id}/synchronize` |
| List permissions | `GET /access-control/permissions` |
| Get permission | `GET /access-control/permissions/{permission_id}` |
| List permission roles | `GET /access-control/permissions/{permission_id}/roles` |

Deactivating a service immediately prevents all of its permissions from
authorizing access, even when role-permission relationships remain stored.

## 14. Run tests

The test suite uses an isolated in-memory SQLite database for service-level
tests:

```bash
pytest -q
```

Run syntax validation:

```bash
python -m compileall -q app alembic tests
```

Run the application import check:

```bash
python -c "from app.main import app; print(app.title)"
```

The tests do not replace PostgreSQL validation. Before production, run
`alembic upgrade head` against a disposable PostgreSQL database and exercise
the complete API flow.

## 15. Production checklist

Before deploying:

- [ ] Use PostgreSQL, not SQLite.
- [ ] Store secrets in a secret manager.
- [ ] Use different secrets for environments.
- [ ] Restrict network access to the application and database.
- [ ] Configure the real Auth verified-user dependency.
- [ ] Run migrations before starting application workers.
- [ ] Register and synchronize ACM's own permissions.
- [ ] Run administrator bootstrap once.
- [ ] Register each service from a trusted filesystem path.
- [ ] Assign roles and permissions through the ACM API.
- [ ] Monitor ACM availability and authorization failures.

## 16. Troubleshooting

### `401 Invalid authentication credentials`

Check that the request has a valid bearer token and that the Auth identity
exists, is active, and is verified. Also confirm that the Auth package and its
`AUTH_DATABASE_URL` are configured in the process before the first Auth import.

### `403 Forbidden`

Check all of the following:

1. The user has an active role.
2. The role has the required permission.
3. The permission is active.
4. The owning service is active.
5. The calling user has the correct ACM management permission for an admin
   operation.

### `Permission configuration path is outside the trusted root`

Move the file under `PERMISSION_CONFIG_ROOT`, or correct the environment
variable to the intended trusted directory.

### A permission is inactive after synchronization

The permission declaration is missing from the service configuration file.
Add it back and run synchronization again. ACM preserves the old role
relationship and reactivates the permission.


## 17. Project layout

```text
app/
  core/          settings and async database
  model/         SQLAlchemy entities
  schema/        Pydantic request and response models
  services/      authorization and business rules
  integration/   declarations and Auth helpers
  routes/        administration APIs
  main.py        FastAPI application factory and app instance
alembic/         database migrations
tests/           isolated automated tests
api_contract.md  complete route and function contract
```

## Security rules for services and deployments

- A service may only declare permissions that start with its own identifier, for example `oms.` for `oms`. For an identifier with dashes, underscores work too (`stock-room` may use `stock_room.`).
- Permission files may only come from `PERMISSION_SOURCE_ALLOWED_REPOSITORIES` (exact `owner/name` entries or `owner/*`) and `PERMISSION_SOURCE_ALLOWED_BRANCHES`.
- If the `access_control` service is already inactive, run `os-acm-bootstrap-admin --reactivate-acm-service` on the server to restore it.
- Build the image with `docker build --secret id=gh_token,env=GH_TOKEN .`. The token is not stored in the image or its history.
- `FORWARDED_ALLOW_IPS` lists the proxies whose `X-Forwarded-For` header is believed. `.env` is never copied into the image, and values from the environment win over a mounted `.env`.
