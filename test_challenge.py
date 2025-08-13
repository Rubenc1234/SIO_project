
'''
1. Cliente pede challenge (nonce) para o email.
2. Cliente envia password + nonce para o login.
3. Servidor valida a password (com check_password) e verifica o nonce.
4. JWT é emitido se tudo estiver correto.
'''

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

import time
import requests
import hashlib

BASE_URL = "https://localhost:5000/api/auth"

email = "user1@example.com"
password = "Pass1234"

# 1. Solicitar nonce (número aleatório) -> sempre !=
resp = requests.post(f"{BASE_URL}/challenge", json={"email": email}, verify=False)
nonce = resp.json()["nonce"]

# 2. Gera hash temporário
# server armazena 2 hash, bcrypt e sha256
password_sha256 = hashlib.sha256(password.encode()).hexdigest()
# 2x hash para evitar atauqes de replay, da sempre valor != por causa do nonce
temp_hash = hashlib.sha256((password_sha256 + nonce).encode()).hexdigest()

# 3. Faz login
resp = requests.post(f"{BASE_URL}/login", json={
    "email": email,
    "nonce": nonce,
    "password_hash": temp_hash
}, verify=False)
print(resp.json())



email = "user2@example.com"
wrong_password = "WrongPass123"

def get_nonce(email):
    resp = requests.post(f"{BASE_URL}/challenge", json={"email": email}, verify=False)
    if resp.status_code == 200:
        return resp.json()["nonce"]
    else:
        print("Erro ao pedir nonce:", resp.status_code, resp.text)
        return None

def try_login(email, password, nonce):
    password_sha256 = hashlib.sha256(password.encode()).hexdigest()
    temp_hash = hashlib.sha256((password_sha256 + nonce).encode()).hexdigest()
    resp = requests.post(f"{BASE_URL}/login", json={
        "email": email,
        "nonce": nonce,
        "password_hash": temp_hash
    }, verify=False)
    print(f"Login attempt: {resp.status_code} {resp.text}")

print("Testando rate limiting para user2:")

# Tenta 6 vezes com password errada (bc MAX_ATTEMPTS = 5)
for i in range(6):
    print(f"\nTentativa {i+1} (senha errada):")
    nonce = get_nonce(email)
    if nonce:
        try_login(email, wrong_password, nonce)
    time.sleep(1)  # simular pessoa a tentar várias vezes

# Agora tentar com a password correta (deve estar bloqueado)
print("\nTentativa com password correta (depois de bloqueio):")
nonce = get_nonce(email)
if nonce:
    try_login(email, password, nonce)