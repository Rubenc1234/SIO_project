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
