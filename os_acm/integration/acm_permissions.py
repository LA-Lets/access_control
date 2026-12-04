from os_acm.integration.permissions import add_permission

add_permission("access_control.role.create", "Create ACM roles")
add_permission("access_control.role.list", "List ACM roles")
add_permission("access_control.role.update", "Update ACM role metadata")
add_permission("access_control.role.clone", "Clone ACM roles")
add_permission("access_control.role.delete", "Delete ACM roles")
add_permission(
    "access_control.role.permission.assign",
    "Assign permissions to ACM roles",
)
add_permission(
    "access_control.role.permission.assign_any",
    "Assign any active permission to ACM roles",
)
add_permission(
    "access_control.role.permission.remove",
    "Remove permissions from ACM roles",
)
add_permission(
    "access_control.role.permissions.list",
    "List permissions assigned to an ACM role",
)
add_permission("access_control.permission.list", "List ACM permissions")
add_permission("access_control.permission.read", "Read an ACM permission")
add_permission(
    "access_control.permission.roles.list",
    "List roles containing an ACM permission",
)
add_permission("access_control.service.create", "Register ACM services")
add_permission("access_control.service.list", "List ACM services")
add_permission("access_control.service.read", "Read an ACM service")
add_permission("access_control.service.update", "Update ACM service metadata")
add_permission(
    "access_control.service.active.update",
    "Activate or deactivate ACM services",
)
add_permission(
    "access_control.service.permissions.list",
    "List permissions owned by an ACM service",
)
add_permission(
    "access_control.service.permissions.synchronize",
    "Synchronize permissions for an ACM service",
)
add_permission("access_control.user_role.assign", "Assign an ACM role to a user")
add_permission("access_control.user_role.read", "Read a user's ACM role")
add_permission("access_control.user_role.remove", "Remove a user's ACM role")
add_permission("access_control.role.users.list", "List users assigned to an ACM role")
