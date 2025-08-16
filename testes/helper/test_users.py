# testes/helper/test_users.py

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
# USER MANAGEMENT FUNCTIONS
# --------------------------

def add_user_to_org(username, email, password, organization_id, role, token):
    resp = requests.post(
        f"{BASE_URL}/users/",
        json={
            "username": username,
            "email": email,
            "password": password,
            "organization_id": organization_id,
            "role": role
        },
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Add new user '{username}' as '{role}' in org '{organization_id}': {resp.status_code} - {resp.text}")
    assert resp.status_code == 201, f"Failed to add user '{username}' as '{role}' in org '{organization_id}': {resp.status_code} - {resp.text}"
    return resp.json().get("id")


def get_users(organization_id, token):
    resp = requests.get(
        f"{BASE_URL}/users",
        params={"organization_id": organization_id},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Get users in org '{organization_id}': {resp.status_code} - {resp.text}")
    assert resp.status_code == 200, f"Failed to get users in org '{organization_id}': {resp.status_code} - {resp.text}"
    return resp.json()


def update_user(user_id, data, token):
    resp = requests.patch(
        f"{BASE_URL}/users/{user_id}",
        json=data,
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Update user '{user_id}': {resp.status_code} - {resp.text}")
    assert resp.status_code == 200, f"Failed to update user '{user_id}': {resp.status_code} - {resp.text}"
    return True


def delete_user(user_id, token):
    resp = requests.delete(
        f"{BASE_URL}/users/{user_id}",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Delete user '{user_id}': {resp.status_code} - {resp.text}")
    assert resp.status_code == 200, f"Failed to delete user '{user_id}': {resp.status_code} - {resp.text}"
    return True
