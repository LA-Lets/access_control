from os_acm.integration.permissions import add_permission

add_permission("access_control.role.manage", "Manage ACM roles")
add_permission("access_control.permission.manage", "Manage ACM permissions")
add_permission("access_control.service.manage", "Manage ACM services")
add_permission("access_control.user_role.manage", "Manage ACM user-role assignments")
