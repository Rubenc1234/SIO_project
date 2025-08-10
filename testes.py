import requests
from models import db
from app import app

BASE_URL = "http://127.0.0.1:5000/api"
HEADERS = {"Content-Type": "application/json"}


def print_step(title):
    print("\n" + "=" * 50)
    print(title)
    print("=" * 50)


def register_user(username, email, password):
    resp = requests.post(
        f"{BASE_URL}/auth/register",
        json={"username": username, "email": email, "password": password}
    )
    print(f"Register {username}: {resp.status_code} {resp.text}")
    return resp.json().get("id")


def login(email, password):
    resp = requests.post(
        f"{BASE_URL}/auth/login",
        json={"email": email, "password": password}
    )
    print(f"Login {email}: {resp.status_code} {resp.json()}")
    if resp.status_code == 200:
        return resp.json()["Access_token"]
    return None


def create_org(name, token):
    resp = requests.post(
        f"{BASE_URL}/organizations/",
        json={"name": name},
        headers={"Authorization": f"Bearer {token}"}
    )
    print(f"Create org '{name}': {resp.status_code} {resp.json()}")
    if resp.status_code == 201:
        return resp.json()["id"]
    return None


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
        headers={"Authorization": f"Bearer {token}"}
    )
    print(f"Add user '{username}' as '{role}' in org '{organization_id}': {resp.status_code} {resp.json()}")
    return resp.json().get("id")


def add_existing_user_to_org(user_id, organization_id, role, token):
    resp = requests.post(
        f"{BASE_URL}/organizations/{organization_id}/members",
        json={
            "user_id": user_id,
            "role": role
        },
        headers={"Authorization": f"Bearer {token}"}
    )
    print(f"Add existing user '{user_id}' as '{role}' in org '{organization_id}': {resp.status_code} {resp.json()}")
    return resp.status_code == 201


def clean_db():
    with app.app_context():
        meta = db.metadata
        for table in reversed(meta.sorted_tables):
            db.session.execute(table.delete())
        db.session.commit()


def refresh_token(refresh_token):
    resp = requests.post(
        f"{BASE_URL}/auth/refresh",
        headers={"Authorization": f"Bearer {refresh_token}"}
    )
    print(f"Refresh token: {resp.status_code} {resp.json()}")
    if resp.status_code == 200:
        return resp.json()["Access_token"]
    return None


def update_user(user_id, data, token):
    resp = requests.patch(
        f"{BASE_URL}/users/{user_id}",
        json=data,
        headers={"Authorization": f"Bearer {token}"}
    )
    print(f"Update user '{user_id}': {resp.status_code} {resp.json()}")
    return resp


def delete_user(user_id, token):
    resp = requests.delete(
        f"{BASE_URL}/users/{user_id}",
        headers={"Authorization": f"Bearer {token}"}
    )
    print(f"Delete user '{user_id}': {resp.status_code} {resp.json()}")
    return resp


def get_users(org_id, token):
    resp = requests.get(
        f"{BASE_URL}/users",
        params={"organization_id": org_id},
        headers={"Authorization": f"Bearer {token}"}
    )
    try:
        data = resp.json()
    except Exception:
        data = resp.text
    print(f"Get users in org '{org_id}': {resp.status_code} {data}")
    return resp


if __name__ == "__main__":
    with app.app_context():
        clean_db()

    pwd = "Pass1234"

    print_step("1. Register user1 and user2")
    user1_id = register_user("user1", "user1@example.com", pwd)
    user2_id = register_user("user2", "user2@example.com", pwd)

    print_step("2. Login user1 and user2")
    token1 = login("user1@example.com", pwd)
    token2 = login("user2@example.com", pwd)

    print_step("3. user1 creates org1")
    org1_id = create_org("Org1", token1)

    print_step("4. user2 creates org2")
    org2_id = create_org("Org2", token2)

    print_step("5. user1 adds user2 to org1 as viewer")
    add_existing_user_to_org(user2_id, org1_id, "viewer", token1)

    print_step("6. user2 adds user3 to org2 as editor")
    add_user_to_org("user3", "user3@example.com", pwd, org2_id, "editor", token2)

    print_step("7. Fazer login para obter token")

    # 1 - Login novamente com user2 para obter token e usa-lo em outras ações
    resp_login = requests.post(
        f"{BASE_URL}/auth/login",
        json={"email": "user2@example.com", "password": pwd}
    )
    tokens_user2 = resp_login.json()
    old_access = tokens_user2["Access_token"]
    refresh_tkn = tokens_user2["Refresh_token"]

    print_step("7.1 verifica se o user2 está na org2")
    get_users(org2_id, old_access) 

    print_step("7.1 verifica se o user2 está na org1")
    get_users(org1_id, old_access) 

    print_step("7.5 fazer refresh do token")
    # 2 - Refresh token -> obter novo access (só devia ser usado caso o outro expirasse, mas whatever...)
    new_access = refresh_token(refresh_tkn)

    print_step("7.5 fazer update do user2 com o novo token")
    # 3 - Update user2 com novo token (deve funcionar)
    update_user(user2_id, {"username": "user2_updated"}, new_access)

    print_step("7.7 fazer update do user2, mas agora é o admin da org")
    resp_login_user1 = requests.post(
        f"{BASE_URL}/auth/login",
        json={"email": "user1@example.com", "password": pwd}
    )
    token_user1 = resp_login_user1.json()["Access_token"]

    update_user(user2_id, {"username": "user2_updated_by_admin"}, token_user1)

    # print_step("7.9 Eleminar user2 com o token novo")
    # 5 - Delete user2 com o token novo
    # delete_user(user2_id, new_access)