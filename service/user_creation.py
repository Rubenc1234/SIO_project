# service/user_creation.py.py
from models import db, UserModel
from utils.validators import validate_email, password_strength
from flask_restful import abort

def create_user(username, email, password, organization_id, role=None):
    if not validate_email(email):
        abort(400, message="Email inválido")

    if not password_strength(password):
        abort(400, message="A senha deve ter pelo menos 8 caracteres e conter pelo menos 1 número.")

    if UserModel.query.filter_by(username=username).first():
        abort(409, message="Username já existe")

    if UserModel.query.filter_by(email=email).first():
        abort(409, message="Email já existe")

    user = UserModel(
        username=username,
        email=email,
        organization_id=organization_id,
        role=role
    )
    user.set_password(password)

    db.session.add(user)
    db.session.commit()
    return user
