# service/user_creation.py.py
from models import db, UserModel, UserOrganizationRole
from utils.validators import validate_email, password_strength
from flask_restful import abort
from config import VALID_ROLES
import os

# caminho base das listas
TOP_PASS_LISTS_DIR = os.path.join(os.path.dirname(__file__), "..", "TopPassLists")

def is_password_pwned(password: str) -> bool:
    # procura pass na lista com passes do mesmo comprimento
    pwd_len = len(password)
    wordlist_file = os.path.join(TOP_PASS_LISTS_DIR, f"pwned_{pwd_len}.txt")

    if not os.path.exists(wordlist_file):
        return False  # não temos lista para esse tamanho

    # errors -> caracteres mal formatados
    with open(wordlist_file, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            # password\n != password
            if line.strip() == password:
                return True
    return False

def create_user(username, email, password, role=None, organization_id=None):
    if not validate_email(email):
        abort(400, message="Email inválido")

    if not password_strength(password):
        abort(400, message="A senha deve ter pelo menos 8 caracteres e conter pelo menos 1 (número, maiuscula, minuscula e caracter especial).")
    
    if is_password_pwned(password):
        abort(400, message="A senha escolhida é demasiado comum e não pode ser usada.")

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
