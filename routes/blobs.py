# routes/blobs.py

import io
import os
import hashlib
import secrets
from flask import after_this_request, request, send_file
from flask_restful import Resource
from flask_jwt_extended import get_jwt, get_jwt_identity
from models import BlobDeviceKeyModel, BlobUserKeyModel, UserModel, UserOrganizationRole, db, BlobModel, BlobVersionModel
from routes.devices import authenticate_org
from utils.crypto import encrypt_with_aes_stream, decrypt_blob_key_for_user, derive_org_key, decrypt_with_aes_stream
from utils.validators import validate_device_key

BLOB_STORAGE_DIR = 'blob_storage/'

# gera blob_key aleatório para cada blob, para dps o cifrar
# dps cifra-se a chave com SHA256(master_key + org_id)
# e guarda na DB para cada user da org
# (para dps decifrar o blob)

# random 256-bit AES
def generate_blob_key():
    return secrets.token_bytes(32)

# POST /api/auth/orgs/<org_id>/blobs/
class Blobs(Resource):
    @authenticate_org(['admin', 'editor'])
    def post(self, org_id):
        current_user = get_jwt_identity()
        
        # Lê todo o corpo como bytes
        raw_data = request.get_data()
        if not raw_data:
            return {'message': 'No data provided'}, 400

        # Salva para um ficheiro temporário (para n ter q ir ao request sempre, se a msg for muito grande)
        temp_input_path = os.path.join(BLOB_STORAGE_DIR, f"tmp_upload_{secrets.token_hex(8)}")
        with open(temp_input_path, "wb") as f:
            f.write(raw_data)

        # calcular hash do ficheiro original
        sha256_hash = hashlib.sha256()
        with open(temp_input_path, "rb") as f:
            for chunk in iter(lambda: f.read(64 * 1024), b""):
                sha256_hash.update(chunk)
        blob_hash = sha256_hash.hexdigest()
        blob_id = f"sha256:{blob_hash}"

        # verificar duplicado
        if BlobModel.query.filter_by(blob_id=blob_id).first():
            os.remove(temp_input_path)
            return {'message': 'Blob já existe', 'blob_id': blob_id}, 409

        # gerar chave AES para o blob
        blob_key = generate_blob_key()

        # ficheiro de saída cifrado
        encrypted_path = os.path.join(BLOB_STORAGE_DIR, blob_hash)
        file_hash = encrypt_with_aes_stream(temp_input_path, encrypted_path, blob_key)
        blob_id = f"sha256:{file_hash}"

        # remover temporário
        os.remove(temp_input_path)

        # metadata
        blob = BlobModel(
            blob_id=blob_id,
            org_id=org_id,
            uploader_id=current_user,
            size=os.path.getsize(encrypted_path),
            encrypted=True,
            hash=blob_hash
        )
        db.session.add(blob)

        version = BlobVersionModel(
            blob_id=blob_id,
            uploader_id=current_user,
            size=os.path.getsize(encrypted_path),
            hash=blob_hash
        )
        db.session.add(version)

        # chave do blob cifrada para cada user da org
        org_users = (
            UserModel.query
            .join(UserOrganizationRole, UserModel.id == UserOrganizationRole.user_id)
            .filter(UserOrganizationRole.organization_id == org_id)
            .all()
        )
        from utils.crypto import encrypt_blob_key_for_user, derive_org_key
        for user in org_users:
            wrapped = encrypt_blob_key_for_user(blob_key, org_id)
            db.session.add(BlobUserKeyModel(
                blob_id=blob_id,
                user_id=user.id,
                encrypted_blob_key=wrapped
            ))
        
        # chave do blob cifrada para cada device da org
        from models import DeviceModel
        org_devices = (
            DeviceModel.query
            .filter(DeviceModel.org_id == org_id)
            .all()
        )
        for device in org_devices:
            # gera a versão cifrada para o device
            wrapped_device = encrypt_blob_key_for_user(blob_key, org_id)
            db.session.add(BlobDeviceKeyModel(
                blob_id=blob_id,
                device_id=device.id,
                encrypted_blob_key=wrapped_device
            ))

        db.session.commit()

        return {'message': 'Blob uploaded successfully', 'blob_id': blob_id}, 201

# GET /api/auth/orgs/<org_id>/blobs/<blob_id>
class Blob(Resource):
    @authenticate_org(['admin', 'editor'], allow_device=True)
    def get(self, org_id, blob_id):

        blob = BlobModel.query.filter_by(blob_id=blob_id, org_id=org_id).first()
        if not blob:
            return {'message': 'Blob não encontrado'}, 404

        jwt_data = get_jwt()
        current_identity = get_jwt_identity()

        if jwt_data.get("type") == "device":
            buk = BlobDeviceKeyModel.query.filter_by(blob_id=blob_id, device_id=current_identity).first()
            print(f"Device {current_identity} trying to access blob {blob_id}")
        else:
            buk = BlobUserKeyModel.query.filter_by(blob_id=blob_id, user_id=current_identity).first()
            print(f"User {current_identity} trying to access blob {blob_id}")
        if not buk:
            return {'message': 'Sem permissão'}, 403

        blob_key = decrypt_blob_key_for_user(buk.encrypted_blob_key, org_id)

        encrypted_path = os.path.join(BLOB_STORAGE_DIR, blob.hash)
        if not os.path.exists(encrypted_path):
            return {'message': 'Blob file missing'}, 404

        # ficheiro temp decifrado
        temp_output_path = os.path.join(BLOB_STORAGE_DIR, f"tmp_download_{secrets.token_hex(8)}")
        try:
            decrypt_with_aes_stream(encrypted_path, temp_output_path, blob_key, blob.hash)
        except Exception:
            if os.path.exists(temp_output_path):
                os.remove(temp_output_path)
            return {'message': 'Falha a decifrar blob'}, 400

        # apagar ficheiro temp depois de enviar
        @after_this_request
        def remove_file(response):
            try:
                os.remove(temp_output_path)
            except Exception:
                pass
            return response
        
        # suporta ficheiros grandes (streaming controlado pelo send_file)
        # mimetype="application/octet-stream": indica dados binários genéricos
        # as_attachment=True: força o browser a descarregar em vez de abrir inline
        # (evita que o browser tente abrir como texto, PDF, etc.)
        return send_file(
            temp_output_path,
            download_name=f"{blob_id}.bin",
            mimetype="application/octet-stream",
            as_attachment=True
        )