# testes/test_cifra.py

# OBSOLENTO !!! (muito prob)

from utils.crypto import encrypt_blob_large_file, decrypt_blob_large_file

org_id = "org_123"
input_file = "/home/rubencc/3ano/1o_semestre/SIO_PROJ/sio-2425-project-76758_114190_115884/delivery4/pg84.txt"
encrypted_file = "testes/BIG_file.enc"
decrypted_file = "testes/BIG_file_decrypted.txt"

# Encriptação
meta = encrypt_blob_large_file(input_file, encrypted_file, org_id)
print("Encrypted. IV:", meta["iv"], "Hash:", meta["hash"])

# Desencriptação
decrypt_blob_large_file(encrypted_file, decrypted_file, org_id, meta["hash"])
print("Decrypted successfully and verified!")
