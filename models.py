# Tabelas SQLAlchemy
# models.py

from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import uuid
import hashlib

db = SQLAlchemy()

# back_populates é necessário criar relacionamento nas 2 tabelas
# backref cria automaticamente a outra ponta do relacionamento

# uuid : aumenta a privacidade, evita previsibilidade e dificultar enumeração de IDs

# ROLES
class UserOrganizationRole(db.Model):
    __tablename__ = 'user_organization_roles'

    user_id = db.Column(db.String, db.ForeignKey('users.id'), primary_key=True)
    organization_id = db.Column(db.String, db.ForeignKey('organizations.id'), primary_key=True)
    role = db.Column(db.String(20), nullable=False)

    user = db.relationship('UserModel', back_populates='organization_roles')
    organization = db.relationship('OrganizationModel', back_populates='user_roles')


# USER
class UserModel(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.String, primary_key=True, default=lambda: f"user-{uuid.uuid4().hex[:4]}")
    username = db.Column(db.String(64), nullable=False, unique=True)
    email = db.Column(db.String(120), nullable=False, unique=True)
    password_hash = db.Column(db.String(128), nullable=False)  # bcrypt -> impossivel reverter
    
    organization_roles = db.relationship(
        'UserOrganizationRole',
        back_populates='user',
        cascade='all, delete-orphan',
        passive_deletes=True
    )

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)
    
    @property
    def organization_ids(self):
        # retorna lista de org ids
        return [role.organization_id for role in self.organization_roles]


# ORG
class OrganizationModel(db.Model):
    __tablename__ = 'organizations'

    id = db.Column(db.String, primary_key=True, default=lambda: f"org-{uuid.uuid4().hex[:4]}")
    name = db.Column(db.String(100), unique=True, nullable=False)

    user_roles = db.relationship('UserOrganizationRole', back_populates='organization')


# DEVICE
class DeviceModel(db.Model):
    __tablename__ = "devices"
    
    id = db.Column(db.String, primary_key=True, default=lambda: f"dev-{uuid.uuid4().hex[:4]}")
    device_key_hash = db.Column(db.String)  # hash da chave secreta (device_key)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    org_id = db.Column(db.String, db.ForeignKey("organizations.id"))
    group_id = db.Column(db.String, db.ForeignKey("groups.id"), nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "org_id": self.org_id,
            "group_id": self.group_id,
            "created_at": self.created_at.isoformat()
        }


# GROUP
class GroupModel(db.Model):
    __tablename__ = "groups"

    id = db.Column(db.String, primary_key=True, default=lambda: f"group-{uuid.uuid4().hex[:4]}")
    name = db.Column(db.String)

    org_id = db.Column(db.String, db.ForeignKey("organizations.id"))

    def to_dict(self, include_devices=False):
        data = {
            "id": self.id,
            "name": self.name,
            "org_id": self.org_id
        }
        if include_devices:
            data["devices"] = [device.to_dict() for device in self.devices]
        return data
    
    devices = db.relationship(
        "DeviceModel", backref="group", 
        cascade="all, delete-orphan"
    )

# BLOB
class BlobModel(db.Model):
    __tablename__ = "blobs"

    blob_id = db.Column(db.String(70), primary_key=True)  # ex: "sha256:abc123..."
    org_id  = db.Column(db.String, db.ForeignKey("organizations.id"), nullable=False)
    uploader_id = db.Column(db.String, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    size = db.Column(db.Integer, nullable=False)  # tamanho em bytes
    encrypted = db.Column(db.Boolean, default=True)
    hash = db.Column(db.String(64), nullable=False)

    uploader = db.relationship("UserModel", backref="uploaded_blobs")

    def to_dict(self):
        return {
            "blob_id": self.blob_id,
            "uploader_id": self.uploader_id,
            "created_at": self.created_at.isoformat(),
            "size": self.size,
            "encrypted": self.encrypted
        }

class BlobUserKeyModel(db.Model):
    __tablename__ = "blob_user_keys"

    blob_id = db.Column(db.String, db.ForeignKey("blobs.blob_id"), primary_key=True)
    user_id = db.Column(db.String, db.ForeignKey("users.id"), primary_key=True)
    encrypted_blob_key = db.Column(db.LargeBinary, nullable=False)  # AES key cifrada para esse user

    blob = db.relationship("BlobModel", backref="user_keys")
    user = db.relationship("UserModel", backref="blob_keys")

class BlobDeviceKeyModel(db.Model):
    __tablename__ = "blob_device_keys"

    blob_id = db.Column(db.String, db.ForeignKey("blobs.blob_id"), primary_key=True)
    device_id = db.Column(db.String, db.ForeignKey("devices.id"), primary_key=True)
    encrypted_blob_key = db.Column(db.LargeBinary, nullable=False)

    blob = db.relationship("BlobModel", backref="device_keys")
    device = db.relationship("DeviceModel", backref="blob_dev_keys")


# Prob vai ser descartado... TURURU
class BlobVersionModel(db.Model):
    __tablename__ = "blob_versions"
    ## IGNORAR TABELA
    version_id = db.Column(db.String, primary_key=True, default=lambda: f"ver-{uuid.uuid4().hex[:4]}")
    blob_id = db.Column(db.String, db.ForeignKey("blobs.blob_id"))
    uploader_id = db.Column(db.String, db.ForeignKey("users.id"), nullable=True)
    size = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    hash = db.Column(db.String(64), nullable=False)


# CONFIG_SET

# ConfigSet.author_id -> criador do conjunto
class ConfigSetModel(db.Model):
    __tablename__ = "config_sets"

    id = db.Column(db.String, primary_key=True, default=lambda: f"cs-{uuid.uuid4().hex[:4]}")
    name = db.Column(db.String(100), nullable=False)
    author_id = db.Column(db.String, db.ForeignKey("users.id"), nullable=False)
    org_id = db.Column(db.String, db.ForeignKey("organizations.id"), nullable=False)
    group_id = db.Column(db.String, db.ForeignKey("groups.id"), nullable=True)
    device_id = db.Column(db.String, db.ForeignKey("devices.id"), nullable=True)

    group = db.relationship("GroupModel", backref="config_sets")
    device = db.relationship("DeviceModel", backref="config_sets")

    author = db.relationship("UserModel", backref="config_sets")
    organization = db.relationship("OrganizationModel", backref="config_sets")
    versions = db.relationship("ConfigSetVersionModel", backref="config_set", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "author_id": self.author_id,
            "org_id": self.org_id,
            "group_id": self.group_id,
            "device_id": self.device_id
        }

# ConfigSetVersion.author_id -> autor da nova versão
class ConfigSetVersionModel(db.Model):
    __tablename__ = "versioned_config_sets"

    id = db.Column(db.String, primary_key=True, default=lambda: f"ver-{uuid.uuid4().hex[:4]}")
    config_set_id = db.Column(db.String, db.ForeignKey("config_sets.id"), nullable=False)
    version_number = db.Column(db.Integer, nullable=False)
    prev_digest = db.Column(db.String(70), nullable=False)      # sha256:xxxx...
    nonce = db.Column(db.String(64), nullable=False)
    signature = db.Column(db.Text, nullable=False)              # RSA signature
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    author_id = db.Column(db.String, db.ForeignKey("users.id"), nullable=True)
    version_digest = db.Column(db.String(70), nullable=False)   # sha256 final do conjunto


    blobs = db.relationship("ConfigSetBlobModel", backref="config_set_version", cascade="all, delete-orphan")
    author = db.relationship("UserModel", backref="config_set_versions")

    # version_number + config_set_id são únicos (garante que não existem duas versões com mesmo número no mesmo conjunto)
    __table_args__ = (
        db.UniqueConstraint('config_set_id', 'version_number', name='uix_configset_version'),
    )

# config e as suas versões podem ter varios blobs
class ConfigSetBlobModel(db.Model):
    __tablename__ = "config_set_blobs"

    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    config_set_version_id = db.Column(db.String, db.ForeignKey("versioned_config_sets.id"), nullable=False)
    filename = db.Column(db.String, nullable=False)         # ex: "config.json"
    blob_id = db.Column(db.String, db.ForeignKey("blobs.blob_id"), nullable=False)

    blob = db.relationship("BlobModel", backref="config_set_links")


class ConfigSetPermissionModel(db.Model):
    __tablename__ = "config_set_permissions"

    user_id = db.Column(db.String, db.ForeignKey("users.id"), primary_key=True)
    config_set_id = db.Column(db.String, db.ForeignKey("config_sets.id"), primary_key=True)
    permission = db.Column(db.String(20), nullable=False)  # ex: 'read', 'write', 'admin'

    user = db.relationship("UserModel", backref="config_set_permissions")
    config_set = db.relationship("ConfigSetModel", backref="user_permissions")
