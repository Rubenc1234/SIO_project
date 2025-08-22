# routes/configSet.py

import base64
import io
import os
import hashlib
import secrets
from flask import after_this_request, request, send_file
from flask_restful import Resource
from flask_jwt_extended import get_current_user, get_jwt_identity
from models import BlobUserKeyModel, ConfigSetBlobModel, ConfigSetModel, ConfigSetVersionModel, UserModel, UserOrganizationRole, db, BlobModel, BlobVersionModel
from routes.devices import authenticate_org
from utils.crypto import encrypt_with_aes_stream, decrypt_blob_key_for_user, derive_org_key, decrypt_with_aes_stream
from flask_restful import Resource, reqparse, fields, marshal_with, abort
from service.create_config import create_config
from flask_restful import fields, marshal
from models import db
from utils.rsa import load_private_key, verify_signature
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

configSet_creation_args = reqparse.RequestParser()
configSet_creation_args.add_argument('name', type=str, required=True, help='name cannot be empty')
configSet_creation_args.add_argument('group', type=str, required=True, help='group cannot be empty')
configSet_creation_args.add_argument('device', type=str, required=True, help='device cannot be empty')

# lambda pq ta author_id e nao author...
config_set_fields = {
    'id': fields.String,
    'name': fields.String,
    'author': fields.String(attribute=lambda obj: obj.author_id)
}

# POST /api/auth/orgs/<string:org_id>/configsets -> creation
# Body: {"name": "my-firewall-config", "group": "group-X", "device": "dev-"}
# Response: 201 Created - {"id": "cs-...", "name": "my-firewall-config", "author": "user-X"}
class ConfigSetCreation(Resource):
    @authenticate_org(['admin'])
    @marshal_with(config_set_fields)
    def post(self, org_id):
        current_user = get_jwt_identity()
        args = configSet_creation_args.parse_args()

        config = create_config(
            name=args["name"],
            group=args["group"],
            device=args["device"],
            user_id=current_user,
            org_id=org_id
        )

        # Retorna com marshal
        return config, 201


# GET /api/auth/orgs/<string:org_id>/configsets/{configset_id}
# Response: 200 OK
class ConfigSetList(Resource):
    @authenticate_org(['admin', 'editor', "viewer"], allow_device=True, acl_required=["READ", "ADMIN"])
    def get(self, org_id, configset_id):

        # Verifica se o config set existe e pertence à organização
        config_set = ConfigSetModel.query.filter_by(id=configset_id, org_id=org_id).first()
        if not config_set:
            abort(404, message="Config set not found.")

        # Constrói o dict base do config set
        config_set_dict = {
            "id": config_set.id,
            "name": config_set.name,
            "author": {
                "id": config_set.author.id,
                "name": config_set.author.username
            },
            "org_id": config_set.org_id,
            "group": {
                "id": config_set.group.id if config_set.group else None,
                "name": config_set.group.name if config_set.group else None
            },
            "device": {
                "id": config_set.device.id if config_set.device else None,
            },
            # Lista de versões (metadata)
            "versions": []
        }

        # Preenche a lista de versões
        for version in config_set.versions:
            config_set_dict["versions"].append({
                "version_number": version.version_number,
                "created_at": version.created_at.isoformat(),
                "author": {
                    "id": version.author.id if version.author else None,
                    "name": version.author.username if version.author else None
                }
            })

        return config_set_dict, 200

configSet_update_args = reqparse.RequestParser()
configSet_update_args.add_argument('nonce', type=str, required=True, help='nonce cannot be empty')
configSet_update_args.add_argument('prev', type=str, required=True, help='prev cannot be empty')
configSet_update_args.add_argument('version', type=str, required=True, help='version cannot be empty')
configSet_update_args.add_argument('blobs', type=dict, required=True, help='blobs cannot be empty')

# POST /api/auth/orgs/<string:org_id>/configsets/{configset_id}/versions
# Body: {"nonce": "n1...", "prev": "sha256:p1...", "version": "3", "blobs": {"config.json": "sha256:a1...", "authorized\_keys": "sha256:b2..."}}
# Response: 201 Created - {"version": 3, "author": "user-X", "signature": "RSA:XXX"}
class ConfigSetUpdate(Resource):
    @authenticate_org(['admin', 'editor'], acl_required=["ADMIN", "WRITE"])
    def post(self, org_id, configset_id):
        args = configSet_update_args.parse_args()

        # 1 - Busca o config set
        config_set = ConfigSetModel.query.filter_by(id=configset_id, org_id=org_id).first()
        if not config_set:
            abort(404, message="Config set not found.")

        # 2 - Valida o prev
        last_version = ConfigSetVersionModel.query.filter_by(config_set_id=configset_id)\
                                                 .order_by(ConfigSetVersionModel.version_number.desc())\
                                                 .first()
        expected_prev = last_version.version_digest if last_version else "sha256:" + "0"*64
        if args['prev'] != expected_prev:
            abort(400, message="Invalid prev hash.")
        
        if ConfigSetVersionModel.query.filter_by(config_set_id=configset_id, version_number=int(args['version'])).first():
            abort(400, message="Version number already exists.")

        # 3 - Calcula o version_digest
        digest_input = args['prev'] + args['nonce']
        # Concatenar prev_digest + nonce + (filename + blob_hash) de todos os blobs -> blockchain
        for fname, fhash in sorted(args['blobs'].items()):
            digest_input += fname + fhash
        version_digest = "sha256:" + hashlib.sha256(digest_input.encode()).hexdigest()

        # 🔹 4 - Carregar chave privada da organização
        private_key = load_private_key(org_id)  # pra ler o key da pasta /keys/org_id/private_key.pem

        # 🔹 5 - Assinar o version_digest
        # https://cryptography.io/en/latest/hazmat/primitives/asymmetric/rsa/#signing
        signature_bytes = private_key.sign(
            version_digest.encode(),            # .encode(): converte string ("sha256:") para bytes antes de assinar.
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        #Base64: apenas para transportar no JSON
        signature_b64 = base64.b64encode(signature_bytes).decode()

        # 6 - Cria a nova versão
        new_version = ConfigSetVersionModel(
            config_set_id=configset_id,
            version_number=int(args['version']),
            prev_digest=args['prev'],
            nonce=args['nonce'],
            version_digest=version_digest,
            author_id=get_jwt_identity(),
            signature=signature_b64
        )
        db.session.add(new_version)
        db.session.flush()

        # 7 - Cria os blobs
        for filename, blob_hash in args['blobs'].items():
            blob_record = ConfigSetBlobModel(
                config_set_version_id=new_version.id,
                filename=filename,
                blob_id=blob_hash
            )
            db.session.add(blob_record)

        db.session.commit()

        return {
            "version": new_version.version_number,
            "author": new_version.author_id,
            "signature": new_version.signature,
            "version_digest": new_version.version_digest
        }, 201


# GET /api/auth/orgs/<string:org_id>/configsets/{configset_id}/versions/{version_num}
# Response: 200 OK
class ConfigGetUpdate(Resource):
    @authenticate_org(['admin', 'editor', "viewer"], allow_device=True, acl_required=["READ", "WRITE", "ADMIN"])
    def get(self, org_id, configset_id, version_num):
        # 1 - Buscar a versão específica
        version = ConfigSetVersionModel.query.filter_by(
            config_set_id=configset_id,
            version_number=version_num
        ).first()

        if not version:
            abort(404, message="Versão não encontrada")

        # 2 - Montar lista de blobs dessa versão
        blobs_data = [
            {
                "filename": blob.filename,
                "blob_id": blob.blob_id
            }
            for blob in version.blobs
        ]

        if not verify_signature(org_id, version.version_digest, version.signature):
            abort(400, message="Signature invalid!")


        # 3 - Retornar metadados
        return {
            "version_number": version.version_number,
            "author_id": version.author_id,
            "prev_digest": version.prev_digest,
            "nonce": version.nonce,
            "version_digest": version.version_digest,
            "signature": version.signature,
            "created_at": version.created_at.isoformat(),
            "blobs": blobs_data
        }, 200