# view_db.py
from app import app  # importa o Flask app
from models import db, UserModel, OrganizationModel, UserOrganizationRole

with app.app_context():
    users = UserModel.query.all()
    for u in users:
        print(u.id, u.username, [(r.organization_id, r.role) for r in u.organization_roles])
