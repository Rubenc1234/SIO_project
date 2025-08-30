
# utils/validators.py

import re
import secrets
import time

from flask import abort, json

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
    if not re.search(r"[\W_]", password):  # símbolos ou underscore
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

from config import ATTACK_LOG, BLOCKED, DEVICE_ATTEMPTS, DEVICE_BLOCKED, DEVICE_FAIL_COUNT, DEVICE_MAX_FAILS, DEVICE_RATE_LIMIT, DEVICE_RATE_WINDOW, DEVICE_TEMP_BLOCK, MAX_ATTEMPTS, ATTEMPT_WINDOW, LOGIN_ATTEMPTS, NONCES, NONCE_EXPIRY

# tentativas de login, num periodo de tempo
def is_rate_limited(email):
    now = time.time()
    
    # verifica se ainda está bloqueado
    if email in BLOCKED and now < BLOCKED[email]:
        entry0 = {"email": email, "timestamp": now, "reason": "currently blocked"}
        ATTACK_LOG.append(entry0)
        append_attack_log(entry0)
        return True
    
    attempts = LOGIN_ATTEMPTS.get(email, [])
    # mantem apenas as tentativas recentes
    attempts = [t for t in attempts if now - t < ATTEMPT_WINDOW]
    attempts.append(now)
    LOGIN_ATTEMPTS[email] = attempts
    
    # aumenta conforme o número de tentativas a mais...
    if len(attempts) > MAX_ATTEMPTS:
        extra_attempts = len(attempts) - MAX_ATTEMPTS + 1
        wait_time = min(extra_attempts ** 3, 300)
        BLOCKED[email] = now + wait_time
        entry = {"email": email, "timestamp": now, "reason": f"exceeded attempts, blocked {wait_time}s"}
        ATTACK_LOG.append(entry)
        append_attack_log(entry)
        return True
    
    return False


def is_device_rate_limited(device_id, user_id):
    now = time.time()

    # verifica se está bloqueado
    if device_id in DEVICE_BLOCKED:
        unblock_time = DEVICE_BLOCKED[device_id]
        if unblock_time == "permanent":
            entry = {"device_id": device_id, "user_id": user_id, "timestamp": now, "reason": "device permanently blocked"}
            ATTACK_LOG.append(entry)
            append_attack_log(entry)
            return True
        elif now < unblock_time:
            entry = {"device_id": device_id, "user_id": user_id, "timestamp": now, "reason": "device temporarily blocked"}
            ATTACK_LOG.append(entry)
            append_attack_log(entry)
            return True
        else:
            # bloqueio expirou
            DEVICE_BLOCKED.pop(device_id)

    # tenta obter histórico de tentativas
    attempts = DEVICE_ATTEMPTS.get(device_id, [])

    # remove tentativas antigas fora da janela
    attempts = [ts for ts in attempts if now - ts < DEVICE_RATE_WINDOW]

    if len(attempts) >= DEVICE_RATE_LIMIT:
        DEVICE_BLOCKED[device_id] = now + DEVICE_TEMP_BLOCK

        # incrementa falhas totais
        DEVICE_FAIL_COUNT[device_id] = DEVICE_FAIL_COUNT.get(device_id, 0) + 1

        entry = {"device_id": device_id, "user_id": user_id, "timestamp": now, "reason": f"device exceeded rate limit -> blocked 15min"}
        ATTACK_LOG.append(entry)
        append_attack_log(entry)

        # se total passar limite -> bloqueio permanente
        if DEVICE_FAIL_COUNT[device_id] > DEVICE_MAX_FAILS:
            DEVICE_BLOCKED[device_id] = "permanent"
            entry = {"device_id": device_id, "user_id": user_id, "timestamp": now, "reason": "device permanently blocked after too many fails"}
            ATTACK_LOG.append(entry)
            append_attack_log(entry)
        return True


    # regista nova tentativa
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
    if len(key) < 10:
        return False
    if not re.search(r"[a-z]", key):
        return False
    if not re.search(r"[A-Z]", key):
        return False
    if not re.search(r"[0-9]", key):
        return False
    if not re.search(r"[\W_]", key):
        return False
    return True


# ainda nao usada...
def validate_device(org_id, device_id, token):
    device = DeviceModel.query.filter_by(id=device_id, org_id=org_id).first()
    if not device:
        abort(404, message="Device não encontrado")
    
    # comparar hash/token
    if not secrets.compare_digest(device.secret_key, token):
        abort(403, message="Token do device inválido")
    
    return device

def append_attack_log(entry, filename="attack_log.log"):
    with open(filename, "a") as f:
        f.write(json.dumps(entry) + "\n")
