from sqlalchemy import Boolean, Column, DateTime, ForeignKey, Index, Integer, String, Text, func
from sqlalchemy.orm import relationship
from sqlalchemy.types import Uuid

from os_acm.model.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Service(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "services"

    identifier = Column(String(100), unique=True, nullable=False)
    name = Column(String(150), nullable=False)
    description = Column(String(500))
    permission_config_path = Column(Text, nullable=False)
    is_active = Column(Boolean, default=True, server_default="true", nullable=False)
    deleted_at = Column(DateTime(timezone=True))

    permissions = relationship("Permission", back_populates="service")


class Permission(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "permissions"

    name = Column(String(255), unique=True, nullable=False)
    description = Column(String(500))
    service_id = Column(Uuid, ForeignKey("services.id", ondelete="RESTRICT"), nullable=False)
    is_active = Column(Boolean, default=True, server_default="true", nullable=False)
    metadata_json = Column(Text)

    roles = relationship("RolePermission", back_populates="permission")
    service = relationship("Service", back_populates="permissions")

    __table_args__ = (Index("ix_permissions_service_active", "service_id", "is_active"),)


class Role(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "roles"

    name = Column(String(100), nullable=False)
    description = Column(String(500))
    level = Column(Integer, default=0, server_default="0", nullable=False)
    is_active = Column(Boolean, default=True, server_default="true", nullable=False)
    deleted_at = Column(DateTime(timezone=True))

    permissions = relationship("RolePermission", back_populates="role")
    users = relationship("UserRole", back_populates="role")

    __table_args__ = (Index("ix_roles_name_lower_unique", func.lower(name), unique=True),)

    def clone(self, name: str, description: str | None = None) -> "Role":
        return Role(name=name, description=description or self.description, level=self.level)


class RolePermission(Base):
    __tablename__ = "role_permissions"

    role_id = Column(Uuid, ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    permission_id = Column(Uuid, ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True)

    role = relationship("Role", back_populates="permissions")
    permission = relationship("Permission", back_populates="roles")


class UserRole(Base):
    __tablename__ = "user_roles"

    user_id = Column(Uuid, primary_key=True)
    role_id = Column(Uuid, ForeignKey("roles.id", ondelete="RESTRICT"), nullable=False)
    assigned_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    role = relationship("Role", back_populates="users")

    __table_args__ = (Index("ix_user_roles_role_id", "role_id"),)
