# service/user_creation.py.py
from models import db, UserModel, UserOrganizationRole
from utils.validators import validate_email, password_strength
from flask_restful import abort
from config import VALID_ROLES

def create_user(username, email, password, role=None, organization_id=None):
    if not validate_email(email):
        abort(400, message="Email inválido")

    if not password_strength(password):
        abort(400, message="A senha deve ter pelo menos 8 caracteres e conter pelo menos 1 número.")

    if UserModel.query.filter_by(username=username).first():
        abort(409, message="Username já existe")

    if UserModel.query.filter_by(email=email).first():
        abort(409, message="Email já existe")

    if role != None:
        if role not in VALID_ROLES:
            abort(400, "Role inválido. Deve ser admin, editor ou viewer.")

    user = UserModel(username=username, email=email)
    user.set_password(password)
    db.session.add(user)
    db.session.flush()  # para garantir user.id

    if organization_id != None:
        if role not in VALID_ROLES:
            abort(400, "Role inválido. Deve ser admin, editor ou viewer.")
        relation = UserOrganizationRole(user_id=user.id, organization_id=organization_id, role=role)
        db.session.add(relation)
    db.session.commit()

    return user
