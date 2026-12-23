from os_acm.model import Service
from os_acm.routes.access_control import update_service_route
from os_acm.schema.access_control import ServiceUpdate
from os_acm.services import services


async def test_patch_with_only_the_path_keeps_name_and_description(session, monkeypatch):
    monkeypatch.setattr(services, "_trusted_path", lambda path: path)
    service = Service(
        identifier="crm", name="CRM", description="Customers", permission_config_path="old.py"
    )
    session.add(service)
    await session.commit()

    updated = await update_service_route(
        service.id, ServiceUpdate(permission_config_path="new.py"), session=session
    )

    assert (updated.name, updated.description, updated.permission_config_path) == (
        "CRM",
        "Customers",
        "new.py",
    )
