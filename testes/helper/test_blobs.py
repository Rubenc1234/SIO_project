# testes/helper/test_blobs.py

import hashlib
import requests
from models import db
from app import app

BASE_URL = "https://127.0.0.1:5000/api"
HEADERS = {"Content-Type": "application/json"}

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# --------------------------
# BLOB FUNCTIONS
# --------------------------

def upload_blob(org_id, file_path, token):
    """
    Faz POST para /api/auth/orgs/<org_id>/blobs/ usando requests e retorna blob_id.
    """
    with open(file_path, "rb") as f:
        data = f.read()
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/octet-stream"
        }
        resp = requests.post(
            f"{BASE_URL}/auth/orgs/{org_id}/blobs/",
            data=data,   
            headers=headers,
            verify=False
        )
    print(resp.status_code)
    print(resp.text)

    assert resp.status_code in (200, 201, 409), f"Upload falhou: {resp.text}"

    blob_id = resp.json().get("blob_id")
    assert blob_id is not None, "Resposta não contém blob_id"
    return blob_id


def download_blob(org_id, blob_id, token):
    """
    Faz GET para /api/auth/orgs/<org_id>/blobs/<blob_id> usando requests e retorna bytes do ficheiro.
    """
    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(f"{BASE_URL}/auth/orgs/{org_id}/blobs/{blob_id}", headers=headers, verify=False)
    
    print(f"Download blob: {resp.status_code}")
    assert resp.status_code == 200, f"Download falhou: {resp.text}"
    assert resp.content is not None and len(resp.content) > 0, "Ficheiro devolvido está vazio"
    print(f"Download size: {len(resp.content)} bytes")
    return resp.content

def upload_blob_empty(org_id, token):
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/octet-stream"
    }
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/blobs/",
        data=b"",   # corpo vazio
        headers=headers,
        verify=False
    )
    print(f"Upload vazio: {resp.status_code} - {resp.text}")
    assert resp.status_code == 400
    return resp.json()


def upload_blob_duplicate(org_id, file_path, token):
    # faz upload duas vezes do mesmo ficheiro
    blob_id_1 = upload_blob(org_id, file_path, token)
    blob_id_2 = upload_blob(org_id, file_path, token)
    print(f"Upload duplicado retornou mesmo blob_id: {blob_id_1 == blob_id_2}")
    assert blob_id_1 == blob_id_2
    return blob_id_1


def download_blob_not_found(org_id, token):
    fake_blob_id = "sha256:" + "0"*64
    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/blobs/{fake_blob_id}",
        headers=headers,
        verify=False
    )
    print(f"Download blob inexistente: {resp.status_code} - {resp.text}")
    assert resp.status_code == 404
    return resp.json()


def download_blob_no_permission(org_id, blob_id, token_other):
    headers = {"Authorization": f"Bearer {token_other}"}
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/blobs/{blob_id}",
        headers=headers,
        verify=False
    )
    print(f"Download sem permissão: {resp.status_code} - {resp.text}")
    assert resp.status_code == 403
    return resp.json()


def download_blob_missing_file(org_id, blob_id, token):
    # simula deleção manual do ficheiro cifrado
    import os
    from routes.blobs import BLOB_STORAGE_DIR
    blob_hash = blob_id.split(":")[1]
    encrypted_path = os.path.join(BLOB_STORAGE_DIR, blob_hash)
    if os.path.exists(encrypted_path):
        os.remove(encrypted_path)

    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/blobs/{blob_id}",
        headers=headers,
        verify=False
    )
    print(f"Download ficheiro em falta: {resp.status_code} - {resp.text}")
    assert resp.status_code == 404
    return resp.json()
