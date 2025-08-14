# Tabelas SQLAlchemy
# models.py

from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import uuid
import hashlib

db = SQLAlchemy()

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

    id = db.Column(db.String, primary_key=True, default=lambda: f"user-{uuid.uuid4().hex[:8]}")
    username = db.Column(db.String(64), nullable=False, unique=True)
    email = db.Column(db.String(120), nullable=False, unique=True)
    password_hash = db.Column(db.String(128), nullable=False)  # bcrypt
    password_sha256 = db.Column(db.String(64), nullable=False)  # SHA256(senha)
    
    organization_roles = db.relationship(
        'UserOrganizationRole',
        back_populates='user',
        cascade='all, delete-orphan',
        passive_deletes=True
    )

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
        self.password_sha256 = hashlib.sha256(password.encode()).hexdigest()
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)
    
    @property
    def organization_ids(self):
        # retorna lista de org ids
        return [role.organization_id for role in self.organization_roles]


# ORG
class OrganizationModel(db.Model):
    __tablename__ = 'organizations'

    id = db.Column(db.String, primary_key=True, default=lambda: f"org-{uuid.uuid4().hex[:8]}")
    name = db.Column(db.String(100), unique=True, nullable=False)

    user_roles = db.relationship('UserOrganizationRole', back_populates='organization')


# DEVICE
class DeviceModel(db.Model):
    __tablename__ = "devices"
    
    id = db.Column(db.String, primary_key=True, default=lambda: f"dev-{uuid.uuid4().hex[:8]}")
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

    id = db.Column(db.String, primary_key=True, default=lambda: f"group-{uuid.uuid4().hex[:8]}")
    name = db.Column(db.String)

    org_id = db.Column(db.String, db.ForeignKey("organizations.id"))

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "org_id": self.org_id
        }
    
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


class BlobVersionModel(db.Model):
    __tablename__ = "blob_versions"
    version_id = db.Column(db.String, primary_key=True, default=lambda: f"ver-{uuid.uuid4().hex[:8]}")
    blob_id = db.Column(db.String, db.ForeignKey("blobs.blob_id"))
    uploader_id = db.Column(db.String, db.ForeignKey("users.id"), nullable=True)
    size = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    hash = db.Column(db.String(64), nullable=False)
