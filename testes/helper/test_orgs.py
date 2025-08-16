# testes/helper/test_orgs.py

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
# ORGANIZATION FUNCTIONS
# --------------------------

def create_org(name, token):
    resp = requests.post(
        f"{BASE_URL}/organizations/",
        json={"name": name},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Create org '{name}': {resp.status_code} - {resp.text}")
    assert resp.status_code == 201, f"Failed to create org '{name}': {resp.status_code} - {resp.text}"
    return resp.json().get("id")


def get_orgs(token):
    resp = requests.get(
        f"{BASE_URL}/organizations/",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Get orgs: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200, f"Failed to get orgs: {resp.status_code} - {resp.text}"
    return resp.json()


def add_existing_user_to_org(user_id, organization_id, role, token):
    resp = requests.post(
        f"{BASE_URL}/organizations/{organization_id}/members",
        json={"user_id": user_id, "role": role},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Add existing user '{user_id}' to org '{organization_id}' as '{role}': {resp.status_code} - {resp.text}")
    assert resp.status_code == 201, f"Failed to add user '{user_id}' to org '{organization_id}' as '{role}': {resp.status_code} - {resp.text}"
    return True
