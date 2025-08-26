
# utils/validators.py

import re
import secrets
import time

from flask import abort

def validate_email(email: str) -> bool:
    regex = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    return re.match(regex, email) is not None

def password_strength(password: str) -> bool:
    """
    Verifica se a senha cumpre requisitos mínimos de complexidade:
    - Pelo menos 8 caracteres
    - Contém letra minúscula
    - Contém letra maiúscula
    - Contém número
    - Contém símbolo especial
    """
    if len(password) < 8:
        return False
    if not re.search(r"[a-z]", password):
        return False
    if not re.search(r"[A-Z]", password):
        return False
    if not re.search(r"[0-9]", password):
        return False
    return True

from models import DeviceModel, UserModel, UserOrganizationRole

def get_user_role_in_org(user_id: str, organization_id: str) -> str | None:
    """
    Retorna o role do user numa organização específica,
    ou None se não existir associação.
    """
    role = UserOrganizationRole.query.filter_by(
        user_id=user_id,
        organization_id=organization_id
    ).first()
    
    if role:
        return role.role
    return None

from config import DEVICE_ATTEMPTS, DEVICE_RATE_LIMIT, DEVICE_RATE_WINDOW, MAX_ATTEMPTS, ATTEMPT_WINDOW, LOGIN_ATTEMPTS, NONCES, NONCE_EXPIRY

# tentativas de login, num periodo de tempo
def is_rate_limited(email):
    # tempo em 's'
    now = time.time()
    # Obtem tentativas se o email já as tiver, senao cria uma lista vazia
    attempts = LOGIN_ATTEMPTS.get(email, [])
    # filtra as mais recentes (60s) e Remove as antigas
    attempts = [t for t in attempts if now - t < ATTEMPT_WINDOW]
    # Verifica se deve bloquear
    if len(attempts) >= MAX_ATTEMPTS:
        return True
    attempts.append(now)
    LOGIN_ATTEMPTS[email] = attempts
    return False


def is_device_rate_limited(device_id):
    now = time.time()
    attempts = DEVICE_ATTEMPTS.get(device_id, [])

    # Remove tentativas antigas fora da janela
    attempts = [ts for ts in attempts if now - ts < DEVICE_RATE_WINDOW]

    if len(attempts) >= DEVICE_RATE_LIMIT:
        DEVICE_ATTEMPTS[device_id] = attempts
        return True

    # Registra a nova tentativa
    attempts.append(now)
    DEVICE_ATTEMPTS[device_id] = attempts
    return False

def cleanup_nonces():
    now = time.time()
    # lista de expirados e dps remove do dic
    expired = [email for email, (nonce, ts) in NONCES.items() if now - ts > NONCE_EXPIRY]
    for email in expired:
        del NONCES[email]


def validate_device_key(key):
    return isinstance(key, str) and len(key) >= 10


# ainda nao usada...
def validate_device(org_id, device_id, token):
    device = DeviceModel.query.filter_by(id=device_id, org_id=org_id).first()
    if not device:
        abort(404, message="Device não encontrado")
    
    # comparar hash/token
    if not secrets.compare_digest(device.secret_key, token):
        abort(403, message="Token do device inválido")
    
    return device
