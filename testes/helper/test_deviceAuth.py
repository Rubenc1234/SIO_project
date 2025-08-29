# testes/helper/test_deviceAuth.py

import hashlib
import requests
from app import app
from models import db
from testes.helper.test_auth import print_step, clean_db
from config import NONCE_EXPIRY

BASE_URL = "https://127.0.0.1:5000/api"
HEADERS = {"Content-Type": "application/json"}

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def test_create_device2(org_id, token):
    print("Teste criação de device válido")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": "MySecretKey123V2_"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 201

    device_id = resp.json().get("device_id")
    if not device_id:
        raise Exception("device_id não retornado na criação do device")
    print(f"Device criado com ID: {device_id}")

    return device_id


def test_device_challenge_response(device_id, device_key, token):
    print_step("1 - Solicitar challenge (nonce) para o device")

    # 1. Solicita o nonce
    resp = requests.post(
        f"{BASE_URL}/device/auth/challenge",
        json={"device_id": device_id},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200

    nonce = resp.json().get("nonce")
    if not nonce:
        raise Exception("Nonce não retornado pelo servidor")
    print(f"Nonce recebido: {nonce}")

    print_step("2 - Calcular hash e enviar para /device/auth/verify")
    # 2. Calcula hash: SHA256(nonce + device_key_hash)
    # OBS: device_key_hash = sha256(device_key)
    device_key_hash = hashlib.sha256(device_key.encode()).hexdigest()
    signature = hashlib.sha256((nonce + device_key_hash).encode()).hexdigest()

    resp_verify = requests.post(
        f"{BASE_URL}/device/auth/verify",
        json={"device_id": device_id, "hash": signature},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp_verify.status_code} - {resp_verify.text}")
    assert resp_verify.status_code == 200

    token = resp_verify.json().get("token")
    if not token:
        raise Exception("JWT não retornado após verificação do device")
    print(f"JWT recebido para o device: {token}")
    return token


def test_device_challenge_invalid(device_id, device_key, token):
    print_step("Teste: enviar hash inválido deve falhar")
    # 1. Solicita nonce
    resp = requests.post(
        f"{BASE_URL}/device/auth/challenge",
        json={"device_id": device_id},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    assert resp.status_code == 200
    nonce = resp.json()["nonce"]

    # 2. Calcula hash errado (modifica device_key)
    wrong_key = device_key + "WRONG"
    wrong_hash = hashlib.sha256((nonce + hashlib.sha256(wrong_key.encode()).hexdigest()).encode()).hexdigest()

    resp_verify = requests.post(
        f"{BASE_URL}/device/auth/verify",
        json={"device_id": device_id, "hash": wrong_hash},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp_verify.status_code} - {resp_verify.text}")
    assert resp_verify.status_code == 403


def test_device_challenge_expired(device_id, device_key, token, NONCE_EXPIRY=NONCE_EXPIRY):
    import time
    print_step("Teste: enviar hash após nonce expirar deve falhar")
    resp = requests.post(
        f"{BASE_URL}/device/auth/challenge",
        json={"device_id": device_id},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    assert resp.status_code == 200
    nonce = resp.json()["nonce"]

    # Espera expirar
    time.sleep(NONCE_EXPIRY + 1)

    device_key_hash = hashlib.sha256(device_key.encode()).hexdigest()
    signature = hashlib.sha256((nonce + device_key_hash).encode()).hexdigest()

    resp_verify = requests.post(
        f"{BASE_URL}/device/auth/verify",
        json={"device_id": device_id, "hash": signature},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp_verify.status_code} - {resp_verify.text}")
    assert resp_verify.status_code == 400
