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
# DEvices Function
# --------------------------

def test_create_device(org_id, token):
    print("Teste criação de device válido")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": "MySecretKey123"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 201

    device_id = resp.json().get("device_id")
    if not device_id:
        raise Exception("device_id não retornado na criação do device")
    print(f"Device criado com ID: {device_id}")

    print("Teste criação de device com device_key vazio (deve falhar)")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": ""},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 400

    print("Teste criação de device com device_key inválido (deve falhar)")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": "!!??"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 400

    print("Teste criação de device duplicado (deve falhar)")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": "MySecretKey123"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 409

    return device_id

def test_list_devices(org_id, token):
    print("Teste listar devices válidos")
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200

def test_get_device(org_id, token, device_id):
    print("Teste obter device existente")
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/{device_id}",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200

    print("Teste obter device inexistente (deve falhar)")
    resp = requests.get(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/invalid-device-id",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 404

def test_update_device(org_id, token, device_id):
    print("Teste atualizar device com device_key válido")
    resp = requests.patch(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/{device_id}",
        json={"device_key": "NewSecretKey123456"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200

    print("Teste atualizar device com device_key inválido (deve falhar)")
    resp = requests.patch(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/{device_id}",
        json={"device_key": "badkey"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 400

    # Cria um segundo device com outra chave
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": "AnotherSecretKey999"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    assert resp.status_code == 201
    device2_id = resp.json().get("device_id")

    # Agora tenta atualizar o device2 para a chave do primeiro device (deve dar 409)
    print("Teste atualizar device para device_key já existente (deve falhar)")
    resp = requests.patch(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/{device2_id}",
        json={"device_key": "NewSecretKey123456"},  # chave já usada pelo device1
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 409

    print("Teste atualizar device inexistente (deve falhar)")
    resp = requests.patch(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/invalid-device-id",
        json={"device_key": "NewSecretKey123456"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 404

def test_delete_device(org_id, token, device_id):
    print("Teste deletar device existente")
    resp = requests.delete(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/{device_id}",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 200

    print("Teste deletar device inexistente (deve falhar)")
    resp = requests.delete(
        f"{BASE_URL}/auth/orgs/{org_id}/devices/invalid-device-id",
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 404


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


# --------------------------
# USER MANAGEMENT FUNCTIONS
# --------------------------

def testar_device_auth(MY_DEVICE_ID, MY_SECRET_PLAIN):
    # Calcular o hash da chave pura (igual ao que o servidor tem no banco)
    my_secret_hash = hashlib.sha256(MY_SECRET_PLAIN.encode()).hexdigest()

    # Pedir nonce
    r1 = requests.post(f"{BASE_URL}/device/auth/challenge", json={"device_id": MY_DEVICE_ID}, verify=False)
    if r1.status_code != 200:
        print("Erro ao pedir nonce, status code:", r1.status_code)
        print("Resposta do servidor (texto bruto):", r1.text)
        return
    nonce = r1.json()["nonce"]
    print("Nonce recebido:", nonce)

    # Calcular a assinatura com o nonce e o hash da chave pura
    hash_val = hashlib.sha256((nonce + my_secret_hash).encode()).hexdigest()

    # Enviar a verificação
    r2 = requests.post(f"{BASE_URL}/device/auth/verify", json={
        "device_id": MY_DEVICE_ID,
        "hash": hash_val
    }, verify=False)
    print("Resposta verificação:", r2.status_code, r2.json())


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

def test_ONLY_create_device(org_id, token):
    print("Teste criação de device válido")
    resp = requests.post(
        f"{BASE_URL}/auth/orgs/{org_id}/devices",
        json={"device_key": "MySecretKey123"},
        headers={"Authorization": f"Bearer {token}"},
        verify=False
    )
    print(f"Response status: {resp.status_code} - {resp.text}")
    assert resp.status_code == 201

    device_id = resp.json().get("device_id")
    if not device_id:
        raise Exception("device_id não retornado na criação do device")
    return device_id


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
    #print("SHOUL FAIL: (same user)\n")
    #register_user("user1", "user1@example.com", pwd)
    # Trying to register user with invalid email (should fail)
    #print("SHOUL FAIL: (mail invalido)\n")
    #register_user("user3", "user3mail.com", pwd)

    print_step("2. Login users")
    token1, refresh1 = login("user1@example.com", pwd)
    token2, refresh2 = login("user2@example.com", pwd)
    # Login with wrong password (should fail)
    #print("SHOUL FAIL: (pass errada)\n")
    #login("user1@example.com", "wrongpass")

    print_step("3. user1 creates organization 'Org1'")
    org1_id = create_org("Org1", token1)
    # Duplicate org name (should fail)
    #print("SHOUL FAIL: (Org já existe)\n")
    #create_org("Org1", token1)

    print_step("4. user2 creates organization 'Org2'")
    org2_id = create_org("Org2", token2)

    #print_step("5. List organizations user1 belongs to")
    #get_orgs(token1)

    print_step("5. user1 adds user2 to Org1 as viewer")
    add_existing_user_to_org(user2_id, org1_id, "viewer", token1)
    # Adding again (should fail)
    #print("SHOUL FAIL: (Voltar a adicionar o mesmo user)\n")
    #add_existing_user_to_org(user2_id, org1_id, "viewer", token1)

    #print("Teste de apagar org com users: passou (não permitiu apagar)")

    print_step("6. user2 adds a new user3 to Org2 as editor")
    user3_id = add_user_to_org("user3", "user3@example.com", pwd, org2_id, "editor", token2)

    print_step("7.DEVICES !!!")
    print_step("7.2 creation")
    device_id = test_create_device(org1_id, token1)

    # PASSARAM ESTES TESTES EM COMMENTS !!! (o q quer dizer q verificação dos roles funciona, uwu)
    #print_step("7.3 create device with user2 -> EDITOR token (should pass)")
    #device_id = test_create_device(org1_id, token2)
    #print_step("7.3 create device with user2 -> VIEWER token (should fail)")
    #device_id = test_create_device(org1_id, token2)

    print_step("7.4 list & get devices")
    test_list_devices(org1_id, token1)
    test_get_device(org1_id, token1, device_id)

    print_step("7.6 update devices")
    test_update_device(org1_id, token1, device_id)

    print_step("7.6 delete devices")
    test_delete_device(org1_id, token1, device_id)

    print_step("8. GROUP !!!")

    group_id = test_create_group(org1_id, token1)
    test_list_groups(org1_id, token1)
    test_update_group(org1_id, token1, group_id)
    test_delete_group(org1_id, token1, group_id)

    print_step("9. GROUP DEVICES - creations !!!")
    # Criar grupo
    group_id = test_create_group(org1_id, token1)
    # Criar device
    device_id = test_ONLY_create_device(org1_id, token1)
    print_step("9.3 GROUP DEVICES - ADDs !!!")
    # Adicionar ao grupo
    test_add_device_to_group(org1_id, token1, group_id, device_id)
    # Testar erro com device inexistente
    test_add_nonexistent_device(org1_id, token1, group_id)
    print_step("9.9 GROUP DEVICES - REMOVE !!!")
    # Remover do grupo
    test_remove_device_from_group(org1_id, token1, group_id, device_id)

    print_step("10. DEVICE AUTHENTICATION !!!")

    # Criar device
    device_id = test_ONLY_create_device(org1_id, token1)

    device_key = 'MySecretKey123'
    testar_device_auth(
        MY_DEVICE_ID=device_id,
        MY_SECRET_PLAIN=device_key
    )