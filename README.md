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

From the repository directory:

```bash
git clone <repository-url> access_control
cd access_control
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e '.[test]'
```

On Windows PowerShell, activate the environment with:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -e '.[test]'
```

## 3. Create the database

Create a PostgreSQL database and a user. For example, using `psql` as a
PostgreSQL administrator:

```sql
CREATE USER acm_user WITH PASSWORD 'replace-with-a-long-random-password';
CREATE DATABASE access_control OWNER acm_user;
```

Do not commit the password or any other secret to Git.

## 4. Configure environment variables

Set these variables before running ACM:

```bash
export DATABASE_URL='postgresql+asyncpg://acm_user:password@localhost:5432/access_control'
export PERMISSION_CONFIG_ROOT='/absolute/path/to/trusted-permission-files'
```

### Variable reference

| Variable | Required | Purpose |
|---|---:|---|
| `DATABASE_URL` | Yes | Async PostgreSQL connection string. It must start with `postgresql+asyncpg://`. |
| `PERMISSION_CONFIG_ROOT` | Yes for service registration | Directory containing trusted service permission files. |

For local development, create a `.env` file in the project directory:

```dotenv
DATABASE_URL=postgresql+asyncpg://acm_user:password@localhost:5432/access_control
PERMISSION_CONFIG_ROOT=/absolute/path/to/trusted-permission-files
```

Keep `.env` out of source control. Use a secret manager in production.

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

ACM does not implement login. The default
[`get_current_user`](/workspaces/access_control/app/services/access.py) raises
`401 Unauthorized` until the deployment replaces it with the shared Auth
module's verified-user dependency.

The replacement dependency must:

1. Verify the bearer token using Auth.
2. Reject invalid or expired tokens.
3. Return an object with an `id` property containing the verified user UUID.
4. Never accept a client-supplied `user_id` as proof of identity.

Example application wiring:

```python
from fastapi import Depends
from app.services.access import CurrentUser
from your_auth_module import get_verified_user

from app.services import access

access.get_current_user = get_verified_user
```

Use the project's dependency override mechanism or an application-specific
wrapper in production rather than patching authentication logic into ACM.

Every administrative route is protected by ACM permissions. This prevents the
Admin Panel from bypassing ACM RBAC.

## 8. Register ACM's own permissions

ACM must manage itself using the same RBAC mechanism as other services. Its
permission declarations are in
[`app/integration/acm_permissions.py`](./app/integration/acm_permissions.py):

```python
add_permission("access_control.role.manage", "Manage ACM roles")
add_permission("access_control.permission.manage", "Manage ACM permissions")
add_permission("access_control.service.manage", "Manage ACM services")
add_permission(
    "access_control.user_role.manage",
    "Manage ACM user-role assignments",
)
```

Register this file as the `access_control` service using the protected service
registration API. The file must be inside `PERMISSION_CONFIG_ROOT`.

The service registration payload is:

```json
{
  "identifier": "access_control",
  "name": "Access Control Module",
  "description": "ACM internal permissions",
  "permission_config_path": "/absolute/path/to/app/integration/acm_permissions.py"
}
```

Then synchronize it:

```text
POST /access-control/services/{service_id}/synchronize
```

Permission files are parsed with Python AST. ACM does not execute uploaded
files or accept arbitrary paths.

## 9. Bootstrap the first administrator

Bootstrap is explicit and must target a real Auth `user_id`.

Set the bootstrap target in the environment or pass it directly from trusted deployment code:

```bash
export BOOTSTRAP_ADMIN_USER_ID="11111111-1111-1111-1111-111111111111"
```

```python
import asyncio

from app.core.database import SessionFactory
from app.services import bootstrap_administrator


async def main() -> None:
    async with SessionFactory() as session:
        initialized = await bootstrap_administrator(
            session,
            user_id="11111111-1111-1111-1111-111111111111",
        )
        print("initialized:", initialized)


asyncio.run(main())
```

Bootstrap:

1. Creates or reuses the `ACM Administrator` role.
2. Assigns all registered ACM management permissions.
3. Assigns that explicit Auth `user_id` to the Administrator role.
4. Is a no-op if the same user already has that role.

The operation is idempotent and requires a verified Auth identity. It never
uses a synthetic or all-zero UUID. Do not grant administrative access to the
first arbitrary registration or to a non-human placeholder identity.

## 10. Add a new service

Assume you are integrating TMS.

### Step 10.1: Create a trusted permission file

Create `tms_permissions.py` inside `PERMISSION_CONFIG_ROOT`:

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
`access_control.service.manage`:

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
from app.integration import require_permission
```

Use the Auth module's verified identity dependency:

```python
from fastapi import APIRouter, Depends
from your_auth_module import get_current_user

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

The dependency checks permissions directly through the shared database session.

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

### `401 Authenticated user dependency is not configured`

The application is still using ACM's default placeholder dependency. Wire the
shared Auth module's verified identity dependency as described in section 7.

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
