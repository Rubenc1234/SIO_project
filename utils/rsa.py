from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import (
    hashes,
    serialization,
    padding as symmetric_padding
)
from cryptography.hazmat.primitives.asymmetric import (
    rsa,
    padding as asymmetric_padding
)
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes
)
import os
import json
import base64
import argparse
from cryptography.hazmat.primitives.asymmetric import padding

def generate_key_pair(key_size: int = 2048):
    """Generate RSA key pair"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    return private_key

#private_key = generate_key_pair()
#public_key = private_key.public_key()

# como salvar chaves ?
# guardar em 2 pastas diferentes uma para a publica outra para a privada
# nome do ficheiro devia ser org_name + "_public_key.pem" e org_name + "_private_key.pem"

'''
def save_keys(private_key, public_key, org_name):
    # Serializar a chave privada
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()  # Sem senha
    )

    # Serializar a chave pública
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Salvar a chave privada em um arquivo
    private_key_file = f"{org_name}_private_key.pem"
    with open(private_key_file, 'wb') as private_file:
        private_file.write(private_pem)

    # Salvar a chave pública em outro arquivo
    public_key_file = f"{org_name}_public_key.pem"
    with open(public_key_file, 'wb') as public_file:
        public_file.write(public_pem)

    print(f"Chaves salvas como '{private_key_file}' e '{public_key_file}'.")
'''
# Salvar as chaves
# save_keys(private_key, public_key, org_name)

import os

def save_keys(private_key, public_key, org_name_or_id):
    # Cria a pasta da organização dentro de "keys/"
    org_folder = os.path.join("keys", org_name_or_id)
    os.makedirs(org_folder, exist_ok=True)  # cria a pasta se não existir

    # https://cryptography.io/en/latest/hazmat/primitives/asymmetric/serialization/#cryptography.hazmat.primitives.serialization.PrivateFormat.PKCS8
    # Serializar a chave privada
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )

    # https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/
    # Serializar a chave pública
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    # Salvar os arquivos dentro da pasta da org
    private_key_file = os.path.join(org_folder, "private_key.pem")
    public_key_file = os.path.join(org_folder, "public_key.pem")

    with open(private_key_file, 'wb') as f:
        f.write(private_pem)

    with open(public_key_file, 'wb') as f:
        f.write(public_pem)

    print(f"Chaves salvas em '{org_folder}': private_key.pem e public_key.pem")



def load_private_key(org_id):
    with open(f"keys/{org_id}/private_key.pem", "rb") as key_file:
        return serialization.load_pem_private_key(
            key_file.read(),
            password=None
        )

def load_public_key(org_id):
    pub_path = f"keys/{org_id}/public_key.pem"
    with open(pub_path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def verify_signature(org_id, version_digest: str, signature_b64: str) -> bool:
    pub_key = load_public_key(org_id)
    signature = base64.b64decode(signature_b64)
    try:
        pub_key.verify(
            signature,
            version_digest.encode(),
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False