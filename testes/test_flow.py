# testes/test_flow.py

from testes.helper.test_acls import create_update_acls
from testes.helper.test_auth import print_step, clean_db, register_user, login, refresh_access_token
from testes.helper.test_configSet import create_configset, create_configset_version, get_configset, get_configset_version
from testes.helper.test_users import add_user_to_org, get_users, update_user, delete_user
from testes.helper.test_orgs import create_org, get_orgs, add_existing_user_to_org
from testes.helper.test_blobs import download_blob_missing_file, download_blob_no_permission, download_blob_not_found, upload_blob, download_blob, upload_blob_duplicate
from testes.helper.test_devices import test_create_device, test_list_devices, test_get_device, test_update_device, test_delete_device
from testes.helper.test_groups import test_create_group, test_list_groups, test_update_group, test_delete_group, test_add_device_to_group, test_remove_device_from_group, test_add_nonexistent_device
from testes.helper.test_deviceAuth import test_device_challenge_expired, test_device_challenge_response, test_device_challenge_invalid, test_create_device2

import hashlib
import requests
from models import db
from app import app
import os
import shutil

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

pwd = "Pass1234_"

# roles : [admin, editor, viewer]

if __name__ == "__main__":

    keys_folder = os.path.join(os.getcwd(), "keys")  # pega a pasta atual e adiciona "keys"

    if os.path.exists(keys_folder):
        shutil.rmtree(keys_folder)
    os.makedirs(keys_folder)

    with app.app_context():
        clean_db()
    
    # ----------------------------
    # USERS + ORGS
    # ----------------------------
    
    print_step("1. Register users")
    user1_id = register_user("user1", "user1@example.com", pwd)
    user2_id = register_user("user2", "user2@example.com", pwd)

    print_step("2. Login users")
    token1, refresh1 = login("user1@example.com", pwd)
    token2, refresh2 = login("user2@example.com", pwd)

    print_step("3. Create organizations")
    org1_id = create_org("Org1", token1)
    org2_id = create_org("Org2", token2)

    print_step("4. Add existing user2 to Org1")
    add_existing_user_to_org(user2_id, org1_id, "viewer", token1)

    print_step("4.5 Add user3 to Org1")
    add_user_to_org("user3", "user3@example.com", pwd, org1_id, "viewer", token1)

    print_step("5. List orgs")
    get_orgs(token1)
    get_orgs(token2)

    print_step("6. List users in Org1")
    get_users(org1_id, token1)

    print_step("7. Update user2")
    update_user(user2_id, {"role": "editor"}, token1)

    print_step("8. Delete user2")
    delete_user(user2_id, token1)

    # ----------------------------
    # DEVICES
    # ----------------------------
    print_step("9. Create and test devices in Org1")
    device_id = test_create_device(org1_id, token1)

    print_step("10. List devices")
    test_list_devices(org1_id, token1)

    print_step("11. Get device")
    test_get_device(org1_id, token1, device_id)

    print_step("12. Update device")
    test_update_device(org1_id, token1, device_id)

    #print_step("13. Delete device")
    #test_delete_device(org1_id, token1, device_id)

    # ----------------------------
    # GROUPS
    # ----------------------------
    print_step("14. Create group in Org1")
    group_id = test_create_group(org1_id, token1)

    print_step("15. List groups")
    test_list_groups(org1_id, token1)

    print_step("16. Update group")
    test_update_group(org1_id, token1, group_id)

    print_step("17. Add device to group")
    # cria outro device porque o anterior foi apagado
    new_device_id = test_create_device(org1_id, token1)
    test_add_device_to_group(org1_id, token1, group_id, new_device_id)

    print_step("17.5 List groups devices")
    test_list_groups(org1_id, token1)

    print_step("18. Add nonexistent device (should fail)")
    test_add_nonexistent_device(org1_id, token1, group_id)

    print_step("19. Remove device from group")
    test_remove_device_from_group(org1_id, token1, group_id, new_device_id)

    print_step("20. Delete group")
    test_delete_group(org1_id, token1, group_id)

    # ----------------------------
    # BLOBS
    # ----------------------------
    print_step("21. Admin Upload file to Org1")
    blob_id = upload_blob(org1_id, "/home/rubencc/3ano/epoca_especial/testes/data/pg84.txt", token1)

    print_step("21.5 Error Cases")
    upload_blob_duplicate(org1_id, "/home/rubencc/3ano/epoca_especial/testes/data/pg84.txt", token1)
    download_blob_not_found(org1_id, token1)
    # buscar token do user 3
    token3, refresh3 = login("user3@example.com", pwd)
    download_blob_no_permission(org1_id, blob_id, token3)

    print_step("21.7 Download blob e remover e voltar a procurar")
    conteudo_decifrado = download_blob(org1_id, blob_id, token1)

    with open("/home/rubencc/3ano/epoca_especial/testes/data/pg84.txt", "rb") as f:
        conteudo_original = f.read()
    # Verifica igualdade
    assert conteudo_decifrado == conteudo_original, "O ficheiro decifrado não coincide com o original"

    # elemina o file e tenta procura-lo
    #download_blob_missing_file(org1_id, blob_id, token1)

    # ----------------------------
    # Config_Set + ACLS
    # ----------------------------

    print_step("22.0 Criar grupo e dispositivo para ConfigSet (anteriores foram eleminados)")
    group_id = test_create_group(org1_id, token1)
    new_device_id = test_create_device(org1_id, token1)

    print_step("22. Criar ConfigSet em Org1")
    cs_id = create_configset(org1_id, "firewall-config", group_id, new_device_id, token1)

    print_step("23. Buscar ConfigSet e dar ACLS para poder obter")
    create_update_acls(org1_id, cs_id, user1_id, "ADMIN", token1)
    get_configset(org1_id, cs_id, token1)

    print_step("24. Criar versão inicial do ConfigSet (v1)")
    ver1 = create_configset_version(
        org1_id,
        cs_id,
        "nonce123",
        "sha256:" + "0"*64,         # primeira versão -> prev = "sha256:" + "0"*64
        "1",                        # número da versão
        {"config.json": blob_id},   # blob_id -> formato sha256:xxxx
        token1
    )

    print_step("25. Buscar versão criada")
    get_configset_version(org1_id, cs_id, 1, token1)

    # criar v2
    print_step("26. Criar versão 2 do ConfigSet")
    ver2 = create_configset_version(
        org1_id,
        cs_id,
        "nonce456",
        ver1["version_digest"], 
        "2",
        {"config.json": blob_id},  # manter o blob
        token1
    )

    print_step("27. Buscar versão 2")
    get_configset_version(org1_id, cs_id, 2, token1)

    # ----------------------------
    # Device Auth
    # ----------------------------
    device_key = "NewSecretKey123456_"
    #print_step("28. Testar autenticação de device")
    #device_id = test_create_device2(org1_id, token1)
    print_step("28. obter token do device")
    device_token = test_device_challenge_response(device_id, device_key, token1)
    test_device_challenge_invalid(device_id, device_key, token1)
    
    print_step("29. Testar download de blob com device")
    blob_bytes = download_blob(org1_id, blob_id, device_token)
    
    print_step("30. Buscar ConfigSet com device")
    get_configset(org1_id, cs_id, device_token)
    get_configset_version(org1_id, cs_id, 2, device_token)

    test_device_challenge_expired(device_id, device_key, token1)
