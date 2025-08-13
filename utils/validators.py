
# utils/validators.py

import re
import time

def validate_email(email: str) -> bool:
    regex = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    return re.match(regex, email) is not None

def password_strength(password: str) -> bool:
    return len(password) >= 8 and any(c.isdigit() for c in password)

from models import UserModel, UserOrganizationRole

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

from config import MAX_ATTEMPTS, ATTEMPT_WINDOW, LOGIN_ATTEMPTS, NONCES, NONCE_EXPIRY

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


def cleanup_nonces():
    now = time.time()
    # lista de expirados e dps remove do dic
    expired = [email for email, (nonce, ts) in NONCES.items() if now - ts > NONCE_EXPIRY]
    for email in expired:
        del NONCES[email]

def validate_device_key(key):
    return isinstance(key, str) and len(key) >= 10
