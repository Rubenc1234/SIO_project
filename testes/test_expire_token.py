from time import sleep
from testes.helper.test_auth import clean_db, login, print_step, refresh_access_token, register_user
from testes.helper.test_orgs import get_orgs
import os, shutil
from app import app


pwd = "Pass1234_"

if __name__ == "__main__":

    keys_folder = os.path.join(os.getcwd(), "keys")
    if os.path.exists(keys_folder):
        shutil.rmtree(keys_folder)
    os.makedirs(keys_folder)

    with app.app_context():
        clean_db()
    
    print_step("1. Register user")
    user1_id = register_user("user1", "user1@example.com", pwd)

    print_step("2. Login com token curto")
    token, refresh = login("user1@example.com", pwd)

    print_step("3. Token ainda válido (logo após login)")
    get_orgs(token)

    print_step("4. Aguardar expiração...")
    sleep(5)

    print_step("5. Token antigo (deve falhar)")
    try:
        get_orgs(token)
    except AssertionError as e:
        print(f"Esperado erro com token expirado: {e}")

    print_step("6. Usar refresh token para gerar novo access_token")
    new_token = refresh_access_token(refresh)

    print_step("7. Usar novo token (deve funcionar)")
    get_orgs(new_token)
