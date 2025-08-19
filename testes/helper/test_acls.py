# testes/helper/test_acls.py

import requests
from models import db
from app import app

BASE_URL = "https://127.0.0.1:5000/api"

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# --------------------------
# ACLS FUNCTIONS
# --------------------------

def create_update_acls(org_id, configset_id, user_id, permission, token):
    """
    POST /api/auth/orgs/<org_id>/configsets/<configset_id>/acls
    """
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/configsets/{configset_id}/acls",
        json={"id": user_id, "permission": permission},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Create acl para '{user_id}' in org '{org_id}': {resp.status_code} - {resp.text}")

    assert resp.status_code == 200, f"Falhou a criação da acl: {resp.text}"

    return resp.json()
