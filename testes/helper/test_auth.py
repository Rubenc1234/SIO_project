# testes/helper/test_auth.py

import hashlib
import requests
from models import db
from app import app

BASE_URL = "https://127.0.0.1:5000/api"
HEADERS = {"Content-Type": "application/json"}

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def print_step(title):
    print("\n" + "=" * 60)
    print(title)
    print("=" * 60)

#--------------------------
# AUTHENTICATION FUNCTIONS
# --------------------------

def register_user(username, email, password):
    resp = requests.post(
        f"{BASE_URL}/auth/register",
        json={"username": username, "email": email, "password": password},
        verify=False
    )
    print(f"Register '{username}': {resp.status_code} - {resp.text}")
    assert resp.status_code == 201, f"Failed to register '{username}': {resp.status_code} - {resp.text}"
    return resp.json().get("id")


def login(email, password):
    # 1. Pede o nonce
    resp = requests.post(
        f"{BASE_URL}/auth/challenge",
        json={"email": email},
        verify=False
    )
    if resp.status_code != 200:
        print(f"Login challenge failed for {email}: {resp.status_code} - {resp.text}")
        return None, None
    nonce = resp.json()["nonce"]

    # 2. Calcula o hash
    password_sha256 = hashlib.sha256(password.encode()).hexdigest()
    temp_hash = hashlib.sha256((password_sha256 + nonce).encode()).hexdigest()

    # 3. Faz login
    resp = requests.post(
        f"{BASE_URL}/auth/login",
        json={"email": email, "nonce": nonce, "password_hash": temp_hash},
        verify=False
    )
    print(f"Login '{email}': {resp.status_code} - {resp.text}")
    assert resp.status_code == 200, f"Login failed for {email}: {resp.status_code} - {resp.text}"

    return resp.json()["Access_token"], resp.json()["Refresh_token"]


def refresh_access_token(refresh_token):
    resp = requests.post(
        f"{BASE_URL}/auth/refresh",
        headers={"Authorization": f"Bearer {refresh_token}"},
        verify=False
    )
    print(f"Refresh token: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200, f"Refresh token failed: {resp.status_code} - {resp.text}"
    return resp.json()["Access_token"]

# --------------------------
# UTILS
# --------------------------

def clean_db():
    with app.app_context():
        meta = db.metadata
        for table in reversed(meta.sorted_tables):
            db.session.execute(table.delete())
        db.session.commit()
    print("Database cleaned")