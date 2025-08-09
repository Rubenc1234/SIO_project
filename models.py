# Tabelas SQLAlchemy
# models.py

from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import uuid

db = SQLAlchemy()

class UserModel(db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.String, primary_key=True, default=lambda: f"user-{uuid.uuid4().hex[:8]}")
    username = db.Column(db.String(64), nullable=False, unique=True)
    email = db.Column(db.String(120), nullable=False, unique=True)
    password_hash = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(20), nullable=True)  # pode ser null da 1a vez
    organization_id = db.Column(db.String, db.ForeignKey('organizations.id'), nullable=False)
    
    organization = db.relationship('OrganizationModel', backref='users')

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def __repr__(self):
        return f"User(username = {self.username}, email = {self.email})"


class OrganizationModel(db.Model):
    __tablename__ = 'organizations'

    id = db.Column(db.String, primary_key=True, default=lambda: f"org-{uuid.uuid4().hex[:8]}")
    name = db.Column(db.String(100), unique=True, nullable=False)

    # Relacionamentos reversos automáticos com `backref` em User
