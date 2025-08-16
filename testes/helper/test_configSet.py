# testes/helper/test_configSet.py

import requests
from models import db
from app import app

BASE_URL = "https://127.0.0.1:5000/api"

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --------------------------
# CONFIGSET FUNCTIONS
# --------------------------

def create_configset(org_id, name, group, device, token):
    """
    POST /api/auth/orgs/<org_id>/configsets
    """
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/configset",
        json={"name": name, "group": group, "device": device},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Create configset '{name}' in org '{org_id}': {resp.status_code} - {resp.text}")

    assert resp.status_code == 201, f"Falhou a criação do configset: {resp.text}"

    data = resp.json()
    assert "id" in data, "Resposta não contém 'id'"
    assert data["name"] == name, "Nome do configset não corresponde"

    return data["id"]


def get_configset(org_id, configset_id, token):
    """
    GET /api/auth/orgs/<org_id>/configsets/{configset_id}
    """
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/configsets/{configset_id}",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Get configset '{configset_id}' in org '{org_id}': {resp.status_code} - {resp.text}")

    assert resp.status_code == 200, f"Falhou ao obter configset: {resp.text}"

    data = resp.json()
    assert data["id"] == configset_id, "ID não corresponde"
    assert "versions" in data, "Resposta não contém versões"

    return data


def create_configset_version(org_id, configset_id, nonce, prev, version, blobs, token):
    """
    POST /api/auth/orgs/<org_id>/configsets/{configset_id}/versions
    """
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/configsets/{configset_id}/versions",
        json={
            "nonce": nonce,
            "prev": prev,
            "version": version,
            "blobs": blobs
        },
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Create version '{version}' for configset '{configset_id}' in org '{org_id}': {resp.status_code} - {resp.text}")

    assert resp.status_code == 201, f"Falhou criar versão: {resp.text}"

    data = resp.json()
    assert "version" in data, "Resposta não contém versão"
    assert "signature" in data, "Resposta não contém assinatura"

    return data



def get_configset_version(org_id, configset_id, version_num, token):
    """
    GET /api/auth/orgs/<org_id>/configsets/{configset_id}/versions/{version_num}
    """
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/configsets/{configset_id}/versions/{version_num}",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Get version '{version_num}' of configset '{configset_id}' in org '{org_id}': {resp.status_code} - {resp.text}")

    assert resp.status_code == 200, f"Falhou ao obter versão: {resp.text}"

    data = resp.json()
    assert data["version_number"] == version_num, "Número da versão não corresponde"
    assert "blobs" in data, "Resposta não contém blobs"

    return data
