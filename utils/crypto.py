# utils/crypto.py

import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import secrets

# https://cryptography.io/en/latest/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESGCM

# MASTER_KEY por org (32 bytes)
MASTER_KEY = os.environ.get("BLOB_MASTER_KEY")

# para dps guardar nonce + encrypted_key na DB
# usada no blobs.py
def encrypt_blob_key_for_user(blob_key: bytes, org_id: str) -> bytes:
    org_key = derive_org_key(org_id)
    aesgcm = AESGCM(org_key)            # AES em modo Galois/Counter (GCM
    nonce = secrets.token_bytes(12)     # evitar duplicados (se a cifra for a mesma)
    wrapped = aesgcm.encrypt(nonce, blob_key, None)
    return nonce + wrapped              # devolve nonce + ciphertext+tag (key wrapping) -> para decifrar preciso do nonce

def decrypt_blob_key_for_user(wrapped_key: bytes, org_id: str) -> bytes:
    org_key = derive_org_key(org_id)
    aesgcm = AESGCM(org_key)
    nonce, ct = wrapped_key[:12], wrapped_key[12:]
    return aesgcm.decrypt(nonce, ct, None)

# Gera uma chave AES específica por organização
def derive_org_key(org_id) -> bytes:
    # poe tudo em bytes
    if isinstance(MASTER_KEY, str):
        mk_bytes = bytes.fromhex(MASTER_KEY)
    else:
        mk_bytes = MASTER_KEY

    if isinstance(org_id, str):
        org_bytes = org_id.encode()
    else:
        org_bytes = org_id

    # digest() -> bytes (32B) = chave AES final derivada da master_key + org_id (concatenação)
    return hashlib.sha256(mk_bytes + org_bytes).digest()

# AESGCM -> tag de autenticaçao no final da cifra (integridade++)

import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BLOCK_SIZE = 64 * 1024  # 64 KB por chunk

def encrypt_with_aes_stream(input_path: str, output_path: str, key: bytes):
    aesgcm = AESGCM(key)
    # objeto de hash (para calcular o SHA-256)
    sha256_hash = hashlib.sha256()

    with open(input_path, "rb") as f_in, open(output_path, "wb") as f_out:
        while True:
            block = f_in.read(BLOCK_SIZE)
            if not block:
                break
            # Cada chunk do ficheiro é adicionado a este hash antes de cifrar pra verificar integridade dps
            sha256_hash.update(block)
            nonce = secrets.token_bytes(12)
            encrypted = aesgcm.encrypt(nonce, block, None)
            # guardar nonce (12B) + tamanho do bloco cifrado (4B) + dados cifrados
            # e.x: [NONCE-12B][SIZE-4B][CIPHERTEXT+TAG][NONCE-12B][SIZE-4B][CIPHERTEXT-...]
            # necessario para dps decifrar -> nonce, size

            #  Size = 23 → b'\x00\x00\x00\x17' -> tamanho do bloco cifrado -> armazenado em 4 bytes
            # qwertyuiop12        00 00 00 17        <23 bytes de dados cifrados>
            f_out.write(nonce)
            f_out.write(len(encrypted).to_bytes(4, "big")) # big-endian, mais intuitivo de ler
            f_out.write(encrypted)

    return sha256_hash.hexdigest()  # hash do file original


def decrypt_with_aes_stream(input_path: str, output_path: str, key: bytes, expected_hash: str):
    aesgcm = AESGCM(key)
    sha256_hash = hashlib.sha256()

    with open(input_path, "rb") as f_in, open(output_path, "wb") as f_out:
        while True:
            nonce = f_in.read(12)
            if not nonce:
                break
            # 00 00 00 1B
            size_bytes = f_in.read(4)
            # passa a enc_size = 27 bytes (ciphertext + tag)
            enc_size = int.from_bytes(size_bytes, "big")
            # le exatamente o size
            encrypted = f_in.read(enc_size)
            decrypted = aesgcm.decrypt(nonce, encrypted, None)
            sha256_hash.update(decrypted)
            f_out.write(decrypted)

    if sha256_hash.hexdigest() != expected_hash:
        raise ValueError("Hash mismatch – file may have been tampered with.")

    return True

