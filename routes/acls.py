# testes/acls.py

import base64
import io
import os
import hashlib
import secrets
from flask import after_this_request, request, send_file
from flask_restful import Resource
from flask_jwt_extended import get_current_user, get_jwt_identity
from models import BlobUserKeyModel, ConfigSetBlobModel, ConfigSetModel, ConfigSetPermissionModel, ConfigSetVersionModel, UserModel, UserOrganizationRole, db, BlobModel, BlobVersionModel
from routes.devices import authenticate_org
from utils.crypto import encrypt_with_aes_stream, decrypt_blob_key_for_user, derive_org_key, decrypt_with_aes_stream
from flask_restful import Resource, reqparse, fields, marshal_with, abort
from service.create_config import create_config
from flask_restful import fields, marshal
from models import db
from utils.rsa import load_private_key
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

# POST /api/v1/configsets/{configset_id}/acls -> add update ACLs for a configset
# Body: {"id": "user-...", "permission": "READ"}

configSet_acls_args = reqparse.RequestParser()
configSet_acls_args.add_argument('id', type=str, required=True, help='user_id cannot be empty')
configSet_acls_args.add_argument('permission', type=str, required=True, help='permission cannot be empty')

class ConfigSetAcls(Resource):
    @authenticate_org(['admin'])
    def post(self, org_id, configset_id):
        current_user = get_jwt_identity()
        args = configSet_acls_args.parse_args()

        # Verifica se o user atual é o autor do configset
        #config_set = ConfigSetModel.query.filter_by(id=configset_id, author_id=current_user).first()
        #if not config_set:
        #    abort(403, message="You are not authorized to modify this config set")

        # Verifica se o user existe
        user = UserModel.query.get(args['id'])
        if not user:
            abort(404, message="User not found")

        acl = ConfigSetPermissionModel.query.filter_by(
            config_set_id=configset_id, 
            user_id=args['id']
        ).first()

        if acl:
            # Atualiza permissão
            acl.permission = args['permission']
        else:
            # Cria nova ACL
            acl = ConfigSetPermissionModel(
                config_set_id=configset_id, 
                user_id=args['id'], 
                permission=args['permission'].upper()
            )
            db.session.add(acl)

        db.session.commit()

        db.session.commit()
        return {"message": "ACL updated successfully"}, 200