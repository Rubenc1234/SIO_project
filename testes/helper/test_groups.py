# testes/helper/test_Groups.py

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
# Groups Function
# --------------------------

def test_create_group(org_id, token):
    print("Teste criação de grupo válido")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/groups",
        json={"name": "GrupoTeste1"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 201
    group_id = resp.json().get("id")
    if not group_id:
        raise Exception("group_id não retornado na criação do grupo")
    print(f"Grupo criado com ID: {group_id}")

    print("Teste criação de grupo com nome vazio (deve falhar)")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/groups",
        json={"name": ""},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 400

    print("Teste criação de grupo duplicado (deve falhar)")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/groups",
        json={"name": "GrupoTeste1"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    # Dependendo do backend, pode dar 400 ou 409 — ajustar conforme implementação
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code in [400, 409]

    return group_id


def test_list_groups(org_id, token):
    print("Teste listar grupos")
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/groups",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200
    assert isinstance(resp.json(), list)


def test_update_group(org_id, token, group_id):
    print("Teste atualizar grupo com nome válido")
    resp = requests.patch(
        f"{BASE_URL}/auth/orgs/{org_id}/groups/{group_id}",
        json={"name": "GrupoRenomeado"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200

    print("Teste atualizar grupo inexistente (deve falhar)")
    resp = requests.patch(
        f"{BASE_URL}/auth/orgs/{org_id}/groups/invalid-group-id",
        json={"name": "GrupoX"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 404

    print("Teste atualizar grupo com nome vazio (deve falhar)")
    resp = requests.patch(
        f"{BASE_URL}/auth/orgs/{org_id}/groups/{group_id}",
        json={"name": ""},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 400


def test_delete_group(org_id, token, group_id):
    print("Teste deletar grupo existente")
    resp = requests.delete(
        f"{BASE_URL}/auth/orgs/{org_id}/groups/{group_id}",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code in [200, 204]  # dependendo do backend

    print("Teste deletar grupo inexistente (deve falhar)")
    resp = requests.delete(
        f"{BASE_URL}/auth/orgs/{org_id}/groups/invalid-group-id",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 404


# DEVICE + GROUP
def test_add_device_to_group(org_id, token, group_id, device_id):
    print("Teste adicionar device ao grupo")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/groups/{group_id}/devices",
        json={"device_id": device_id},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200
    assert resp.json().get("device_id") == device_id


def test_remove_device_from_group(org_id, token, group_id, device_id):
    print("Teste remover device do grupo")
    resp = requests.delete(
        f"{BASE_URL}/auth/orgs/{org_id}/groups/{group_id}/devices/{device_id}",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200


def test_add_nonexistent_device(org_id, token, group_id):
    print("Teste adicionar device inexistente (deve falhar)")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/groups/{group_id}/devices",
        json={"device_id": "fake-device-id"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 404
