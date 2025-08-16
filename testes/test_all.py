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


# --------------------------
# AUTHENTICATION FUNCTIONS
# --------------------------

def register_user(username, email, password):
    resp = requests.post(
        f"{BASE_URL}/auth/register",
        json={"username": username, "email": email, "password": password},
        verify=False
    )
    print(f"Register '{username}': {resp.status_code} - {resp.text}")
    if resp.status_code == 201:
        return resp.json().get("id")
    return None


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
    if resp.status_code == 200:
        return resp.json()["Access_token"], resp.json()["Refresh_token"]
    return None, None


def refresh_access_token(refresh_token):
    resp = requests.post(
        f"{BASE_URL}/auth/refresh",
        headers={"Authorization": f"Bearer {refresh_token}"},
        verify=False
    )
    print(f"Refresh token: {resp.status_code} - {resp.text}")
    if resp.status_code == 200:
        return resp.json()["Access_token"]
    return None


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
    if resp.status_code == 201:
        return resp.json().get("id")
    return None


def get_orgs(token):
    resp = requests.get(
        f"{BASE_URL}/organizations/",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Get orgs: {resp.status_code} - {resp.text}")
    if resp.status_code == 200:
        return resp.json()
    return None


def add_existing_user_to_org(user_id, organization_id, role, token):
    resp = requests.post(
        f"{BASE_URL}/organizations/{organization_id}/members",
        json={"user_id": user_id, "role": role},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Add existing user '{user_id}' to org '{organization_id}' as '{role}': {resp.status_code} - {resp.text}")
    return resp.status_code == 201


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
    if resp.status_code == 201:
        return resp.json().get("id")
    return None


def get_users(organization_id, token):
    resp = requests.get(
        f"{BASE_URL}/users",
        params={"organization_id": organization_id},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Get users in org '{organization_id}': {resp.status_code} - {resp.text}")
    if resp.status_code == 200:
        return resp.json()
    return None


def update_user(user_id, data, token):
    resp = requests.patch(
        f"{BASE_URL}/users/{user_id}",
        json=data,
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Update user '{user_id}': {resp.status_code} - {resp.text}")
    return resp.status_code == 200


def delete_user(user_id, token):
    resp = requests.delete(
        f"{BASE_URL}/users/{user_id}",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Delete user '{user_id}': {resp.status_code} - {resp.text}")
    return resp.status_code == 200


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

    if resp.status_code not in (200, 201, 409):
        raise Exception(f"Upload falhou: {resp.json()}")
    
    # mesmo que 409 (duplicado), retorna blob_id
    return resp.json()["blob_id"]


def download_blob(org_id, blob_id, token):
    """
    Faz GET para /api/auth/orgs/<org_id>/blobs/<blob_id> usando requests e retorna bytes do ficheiro.
    """
    headers = {"Authorization": f"Bearer {token}"}
    resp = requests.get(f"{BASE_URL}/auth/orgs/{org_id}/blobs/{blob_id}", headers=headers, verify=False)
    
    if resp.status_code != 200:
        raise Exception(f"Download falhou: {resp.text}")

    return resp.content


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


# --------------------------
# MAIN TEST FLOW
# --------------------------

if __name__ == "__main__":
    with app.app_context():
        clean_db()

    pwd = "Pass1234"

    print_step("1. Register two users")
    user1_id = register_user("user1", "user1@example.com", pwd)
    user2_id = register_user("user2", "user2@example.com", pwd)
    # Trying to register same user (should fail)
    print("SHOUL FAIL: (same user)\n")
    register_user("user1", "user1@example.com", pwd)
    # Trying to register user with invalid email (should fail)
    print("SHOUL FAIL: (mail invalido)\n")
    register_user("user3", "user3mail.com", pwd)

    print_step("2. Login users")
    token1, refresh1 = login("user1@example.com", pwd)
    token2, refresh2 = login("user2@example.com", pwd)
    # Login with wrong password (should fail)
    print("SHOUL FAIL: (pass errada)\n")
    login("user1@example.com", "wrongpass")

    print_step("3. user1 creates organization 'Org1'")
    org1_id = create_org("Org1", token1)
    # Duplicate org name (should fail)
    print("SHOUL FAIL: (Org já existe)\n")
    create_org("Org1", token1)

    print_step("4. user2 creates organization 'Org2'")
    org2_id = create_org("Org2", token2)

    print_step("5. List organizations user1 belongs to")
    get_orgs(token1)

    print_step("6. user1 adds user2 to Org1 as viewer")
    add_existing_user_to_org(user2_id, org1_id, "viewer", token1)
    # Adding again (should fail)
    print("SHOUL FAIL: (Voltar a adicionar o mesmo user)\n")
    add_existing_user_to_org(user2_id, org1_id, "viewer", token1)

    #print("Teste de apagar org com users: passou (não permitiu apagar)")

    print_step("7. user2 adds a new user3 to Org2 as editor")
    user3_id = add_user_to_org("user3", "user3@example.com", pwd, org2_id, "editor", token2)

    print_step("8. Get users of Org1 and Org2")
    get_users(org1_id, token1)
    get_users(org2_id, token2)

    print("SHOUL FAIL: (tentar sqlInjection)\n")
    get_users("1 OR 1=1", token2)

    print_step("9. Refresh user2's access token")
    new_token2 = refresh_access_token(refresh2)

    print_step("10. Update user2's username using old token (should work if token valid)")
    update_user(user2_id, {"username": "user2_updated"}, token2)

    print_step("11. Update user2's username using refreshed token")
    update_user(user2_id, {"username": "user2_updated_again"}, new_token2)

    # falha por causa de n ser admin dele
    print_step("12. Update user3's username using user1's token (admin of Org1) — should fail")
    update_user(user3_id, {"username": "user3_updated_by_user1"}, token1)

    # admin user2 apaga user3
    print_step("13. Delete user3 using user2's token (passes bc user2 is admin of Org2)")
    delete_user(user3_id, token2)

    # falha por nao ser admin dele
    print_step("14. Delete user3 using user1's token (should fail bc not admin of Org2)")
    delete_user(user3_id, token1)

    print_step("15. Final users in Org2")
    get_users(org2_id, token2)

    print_step("16. Cifra e Decifra")
    # Dá erro se tentar com role 'viewer' pq n tem autorizaçao suficiente, NOICE
    # Faz upload
    blob_id = upload_blob(org2_id, "/home/rubencc/3ano/1o_semestre/SIO_PROJ/sio-2425-project-76758_114190_115884/delivery4/pg84.txt", token2)

    # Faz download
    conteudo_decifrado = download_blob(org2_id, blob_id, token2)
    # Lê o ficheiro original
    with open("/home/rubencc/3ano/1o_semestre/SIO_PROJ/sio-2425-project-76758_114190_115884/delivery4/pg84.txt", "rb") as f:
        conteudo_original = f.read()
    # Verifica igualdade
    assert conteudo_decifrado == conteudo_original, "O ficheiro decifrado não coincide com o original"
