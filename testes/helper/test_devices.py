# testes/helper/test_deviceGroup.py

import hashlib
import requests
from models import db
from app import app
from testes.helper.test_auth import print_step, clean_db

BASE_URL = "https://127.0.0.1:5000/api"
HEADERS = {"Content-Type": "application/json"}

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# --------------------------
# DEvices Function
# --------------------------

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

    print("Teste criação de device com device_key vazio (deve falhar)")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": ""},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 400

    print("Teste criação de device com device_key inválido (deve falhar)")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": "!!??"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 400

    print("Teste criação de device duplicado (deve falhar)")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": "MySecretKey123_"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 409

    return device_id

def test_list_devices(org_id, token):
    print("Teste listar devices válidos")
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200

def test_get_device(org_id, token, device_id):
    print("Teste obter device existente")
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/{device_id}",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200

    print("Teste obter device inexistente (deve falhar)")
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/invalid-device-id",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 404

def test_update_device(org_id, token, device_id):
    print("Teste atualizar device com device_key válido")
    resp = requests.patch(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/{device_id}",
        json={"device_key": "NewSecretKey123456_"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200

    print("Teste atualizar device com device_key inválido (deve falhar)")
    resp = requests.patch(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/{device_id}",
        json={"device_key": "badkey"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 400

    # Cria um segundo device com outra chave
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": "AnotherSecretKey999_"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    assert resp.status_code == 201
    device2_id = resp.json().get("device_id")

    # Agora tenta atualizar o device2 para a chave do primeiro device (deve dar 409)
    print("Teste atualizar device para device_key já existente (deve falhar)")
    resp = requests.patch(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/{device2_id}",
        json={"device_key": "NewSecretKey123456_"},  # chave já usada pelo device1
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 409

    print("Teste atualizar device inexistente (deve falhar)")
    resp = requests.patch(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/invalid-device-id",
        json={"device_key": "NewSecretKey123456_"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 404

def test_delete_device(org_id, token, device_id):
    print("Teste deletar device existente")
    resp = requests.delete(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/{device_id}",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200

    print("Teste deletar device inexistente (deve falhar)")
    resp = requests.delete(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/invalid-device-id",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 404