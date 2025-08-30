import time
import hashlib
import requests
import urllib3

from testes.helper.test_auth import login, register_user
from testes.helper.test_orgs import create_org

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BASE_URL = "https://localhost:5000/api"
DEVICE_AUTH_URL = f"{BASE_URL}/device/auth"
pwd = "Pass1234_"

user1_id = register_user("user1D", "user1D@example.com", pwd)
token1, refresh1 = login("user1D@example.com", pwd)
org1_id = create_org("Org1D", token1)

def test_create_device(org_id, token):
    print("Teste criação de device válido")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": "MySecretKey123_"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 201

    device_id = resp.json().get("device_id")
    if not device_id:
        raise Exception("device_id não retornado na criação do device")
    print(f"Device criado com ID: {device_id}")

    # ----------------------------
    # Fluxo challenge/verify + rate limit
    # ----------------------------

    def get_nonce(dev_id):
        r = requests.post(f"{DEVICE_AUTH_URL}/challenge", json={"device_id": dev_id}, headers={"Authorization": f"Bearer {token}"}, verify=False)
        assert r.status_code == 200, f"Erro challenge: {r.status_code} {r.text}"
        return r.json()["nonce"]

    def try_verify(dev_id, dev_key, nonce):
        dev_key_hash = hashlib.sha256(dev_key.encode()).hexdigest()
        signature = hashlib.sha256((nonce + dev_key_hash).encode()).hexdigest()
        r = requests.post(
            f"{DEVICE_AUTH_URL}/verify",
            json={"device_id": dev_id, "hash": signature},
            headers={"Authorization": f"Bearer {token}"},
            verify=False
        )
        print(f"Verify attempt: {r.status_code} {r.text}")
        return r

    print("\nTestando rate limiting para device criado:")

    wrong_key = "WrongSecret123_"

    # Tenta 6 vezes com device_key errada (MAX_ATTEMPTS = 5)
    for i in range(12):
        print(f"\nTentativa {i+1} (device_key errada):")
        nonce = get_nonce(device_id)
        try_verify(device_id, wrong_key, nonce)
        time.sleep(1)

    # Agora tentar com a device_key correta (deve estar bloqueado)
    print("\nTentativa com device_key correta (depois de bloqueio):")
    nonce = get_nonce(device_id)
    r = try_verify(device_id, "MySecretKey123", nonce)
    assert r.status_code in [401, 429], "Deveria estar bloqueado após múltiplas tentativas"

    return device_id

test_create_device(org1_id, token1)