# routes/blobs.py

import io
import os
import hashlib
import secrets
from flask import after_this_request, request, send_file
from flask_restful import Resource
from flask_jwt_extended import get_jwt_identity
from models import BlobUserKeyModel, UserModel, UserOrganizationRole, db, BlobModel, BlobVersionModel
from routes.devices import authenticate_org
from utils.crypto import encrypt_with_aes_stream, decrypt_blob_key_for_user, derive_org_key, decrypt_with_aes_stream

BLOB_STORAGE_DIR = 'blob_storage/'

# random 256-bit AES
def generate_blob_key():
    return secrets.token_bytes(32)

# POST /api/auth/orgs/<org_id>/blobs/
class Blobs(Resource):
    @authenticate_org(['admin', 'editor'])
    def post(self, org_id):
        current_user = get_jwt_identity()
        file = request.files.get('file')
        if not file:
            return {'message': 'No file provided'}, 400

        # guardar upload temporariamente -> uso request.files.get('file') -> nao é muito bom para big files+-
        # Permite ler e processar o ficheiro várias vezes sem depender do stream original da requisição
        temp_input_path = os.path.join(BLOB_STORAGE_DIR, f"tmp_upload_{secrets.token_hex(8)}")
        file.save(temp_input_path)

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

        db.session.commit()

        return {'message': 'Blob uploaded successfully', 'blob_id': blob_id}, 201

# GET /api/auth/orgs/<org_id>/blobs/<blob_id>
class Blob(Resource):
    @authenticate_org(['admin', 'editor', 'viewer'])
    def get(self, org_id, blob_id):
        current_user = get_jwt_identity()

        blob = BlobModel.query.filter_by(blob_id=blob_id, org_id=org_id).first()
        if not blob:
            return {'message': 'Blob não encontrado'}, 404

        buk = BlobUserKeyModel.query.filter_by(blob_id=blob_id, user_id=current_user).first()
        if not buk:
            return {'message': 'Sem permissão'}, 403

        blob_key = decrypt_blob_key_for_user(buk.encrypted_blob_key, org_id)

        encrypted_path = os.path.join(BLOB_STORAGE_DIR, blob.hash)
        if not os.path.exists(encrypted_path):
            return {'message': 'Blob file missing'}, 404

        # ficheiro temporário decifrado
        temp_output_path = os.path.join(BLOB_STORAGE_DIR, f"tmp_download_{secrets.token_hex(8)}")
        try:
            decrypt_with_aes_stream(encrypted_path, temp_output_path, blob_key, blob.hash)
        except Exception:
            if os.path.exists(temp_output_path):
                os.remove(temp_output_path)
            return {'message': 'Falha a decifrar blob'}, 400

        # apagar ficheiro temporário depois de enviar
        '''@after_this_request
        def remove_file(response):
            try:
                os.remove(temp_output_path)
            except Exception:
                pass
            return response
        '''
        return send_file(
            temp_output_path,
            download_name=f"{blob_id}.bin",
            mimetype="application/octet-stream",
            as_attachment=True
        )



'''
    /api/auth/blobs/ -> POST (upload)
    /api/auth/blobs/<blob_id> -> GET (download)
    /api/auth/blobs/<blob_id>/versions -> listar versões
    /api/auth/blobs/<blob_id>/versions/<version_id> -> download versão específica
'''