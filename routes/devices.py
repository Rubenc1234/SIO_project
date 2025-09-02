# routes/devices.py

from functools import wraps
import time
import uuid
from flask_restful import Resource, reqparse, abort
from flask import jsonify
from models import ConfigSetPermissionModel, UserModel, DeviceModel, db
from datetime import timedelta
from config import ACCESS_TOKEN_EXPIRE_MINUTES
from flask_jwt_extended import create_access_token, jwt_required, get_jwt_identity, get_jwt, verify_jwt_in_request
from config import NONCES, NONCE_EXPIRY
import hashlib
from flask import request
from service.user_creation import is_password_pwned
from utils.validators import cleanup_nonces, is_device_rate_limited, validate_device_key

device_creation_args = reqparse.RequestParser()
device_creation_args.add_argument('device_key', type=str, required=True, help='Device key cannot be empty')


def authenticate_org(roles_required=None, allow_device=False, acl_required=None):
    """
    Autentica users ou devices.
    - roles_required: lista de roles permitidas para users
    - allow_device: se True, aceita devices autenticados via JWT
    """
    if roles_required and not isinstance(roles_required, list):
        roles_required = [roles_required]

    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            org_id = kwargs.get("org_id")
            configset_id = kwargs.get("configset_id")
            if not org_id:
                return {"message": "org_id não informado"}, 400

            # verifica JWT (user ou device)
            verify_jwt_in_request()
            identity = get_jwt_identity()  # pode ser user_id ou device_id

            claims = get_jwt()  # buscar o "type"
            # se não é device, tenta user
            if claims.get("type") == "device" and allow_device:
                # token do header Authorization já validado pelo verify_jwt_in_request()
                device_id = identity
                device = DeviceModel.query.filter_by(id=device_id, org_id=org_id).first()
                if not device:
                    return {"message": "Device não encontrado ou não pertence à organização"}, 404

                # aqui o JWT já garante que o device passou pelo challenge/verify
                return f(*args, **kwargs)

            # tenta encontrar o user
            user = UserModel.query.get(identity)
            if user:
                # 1 - garante que o user pertence à org
                orgs_lst = [rel.organization for rel in user.organization_roles]
                if org_id not in [org.id for org in orgs_lst]:
                    return {"message": "User não pertence à organização informada"}, 403

                # 2 - se for ACL baseado em configset, verificar antes dos roles
                if acl_required and configset_id:
                    acl = ConfigSetPermissionModel.query.filter_by(
                        config_set_id=configset_id,
                        user_id=identity
                    ).first()
                    if not acl or acl.permission.upper() not in [p.upper() for p in (acl_required if isinstance(acl_required, list) else [acl_required])]:
                        return {"message": f"User não tem permissão {acl_required} nesse config set"}, 403

                    # ACL OK → ignora roles_required
                    return f(*args, **kwargs)

                # 3 - se não houver ACL, verifica os roles
                if roles_required:
                    user_roles = [rel.role for rel in user.organization_roles if rel.organization_id == org_id]
                    if not any(role in user_roles for role in roles_required):
                        return {"message": f"User precisa de um dos seguintes papéis: {', '.join(roles_required)}"}, 403

                return f(*args, **kwargs)

            return {"message": "Não autorizado"}, 403

        return wrapper
    return decorator


# criar e listar devices
# /api/auth/orgs/<org_id>/devices
class Device(Resource):
    @authenticate_org('admin')
    def get(self, org_id):

        # listar devices -< se tiver permissao, necessario criar tabela para isso...
        devices = DeviceModel.query.filter_by(org_id=org_id).all()
        return jsonify([d.to_dict() for d in devices])

    
    @authenticate_org(['admin', 'editor'])
    def post(self, org_id):

        args = device_creation_args.parse_args()
        device_key = args['device_key']
        if not device_key:
            return {"message": "Device key cannot be empty"}, 400
        if not validate_device_key(device_key):
            return {"message": "Device key inválido"}, 400
        
        if is_password_pwned(device_key):
            abort(400, message="A device key escolhida é demasiado comum e não pode ser usada.")
        
        # Verifica se já existe um device com essa chave
        device_key_hash = hashlib.sha256(device_key.encode()).hexdigest()
        existing_device = DeviceModel.query.filter_by(device_key_hash=device_key_hash, org_id=org_id).first()
        if existing_device: 
            return {"message": "Não foi possível criar o device"}, 409

        
        # Cria o novo device
        new_device = DeviceModel(device_key_hash=hashlib.sha256(device_key.encode()).hexdigest(), org_id=org_id)
        db.session.add(new_device)
        db.session.commit()
        return {"message": "Device criado com sucesso", "device_id": new_device.id}, 201


device_update_args = reqparse.RequestParser()
device_update_args.add_argument('device_key', type=str, required=False, help='Device key optional for update')


# ver detalhes do device, eleminar e editar
# /api/auth/orgs/<org_id>/devices/<device_id>
class Devices(Resource):
    @authenticate_org('admin')
    def get(self, org_id, device_id):
        device = DeviceModel.query.filter_by(id=device_id, org_id=org_id).first()
        if not device:
            return {"message": "Device não encontrado"}, 404
        return jsonify(device.to_dict())

    @authenticate_org('admin')
    def delete(self, org_id, device_id):
        device = DeviceModel.query.filter_by(id=device_id, org_id=org_id).first()
        if not device:
            return {"message": "Device não encontrado"}, 404
        
        db.session.delete(device)
        db.session.commit()
        return {"message": "Device deletado com sucesso"}, 200
    
    @authenticate_org(['admin', 'editor'])
    def patch(self, org_id, device_id):
        device = DeviceModel.query.filter_by(id=device_id, org_id=org_id).first()
        if not device:
            return {"message": "Device não encontrado"}, 404
        
        args = device_update_args.parse_args()
        new_device_key = args.get('device_key')
        
        if new_device_key:
            if not validate_device_key(new_device_key):
                return {"message": "Device key inválido"}, 400
            
            if is_password_pwned(new_device_key):
                abort(400, message="A device key escolhida é demasiado comum e não pode ser usada.")
        
            
            new_device_key_hash = hashlib.sha256(new_device_key.encode()).hexdigest()
            existing_device = DeviceModel.query.filter_by(device_key_hash=new_device_key_hash, org_id=org_id).first()
            if existing_device and existing_device.id != device.id:
                return {"message": "Não foi possível criar o device"}, 409
            
            device.device_key_hash = new_device_key_hash
        
        db.session.commit()
        return {"message": "Device atualizado com sucesso", "device_id": device.id}, 200
    

'''
    Como funciona (passo a passo)

    Device inicia login

        Manda device_id para /device/auth/challenge

        Servidor gera um nonce (número aleatório de uso único) e guarda na memória com tempo de expiração.

        Servidor envia nonce para o device.

    Device responde

        Device concatena nonce + sua device_key secreta.

        Calcula hash (SHA256) disso e envia para /device/auth/verify junto com device_id.

    Servidor verifica

        Pega nonce salvo e device_key do banco.

        Faz o mesmo hash localmente.

        Se bater com o enviado → sucesso → retorna um token JWT para o device.

        Se não bater → falha.
'''

# /api/device/auth/challenge
class DeviceChallenge(Resource):
    @jwt_required()
    def post(self):
        parser = reqparse.RequestParser()
        parser.add_argument("device_id", type=str, required=True)
        args = parser.parse_args()

        user_id = get_jwt_identity()
        user = UserModel.query.get(user_id)
        if not user:
            return {"message": "User não encontrado"}, 403

        device = DeviceModel.query.get(args["device_id"])
        if not device:
            return {"message": "Device not found"}, 404
        
        org_ids = [rel.organization_id for rel in user.organization_roles]
        if device.org_id not in org_ids:
            return {"message": "User não pertence à mesma organização do device"}, 403

        nonce = uuid.uuid4().hex
        NONCES[args["device_id"]] = (nonce, time.time())
        return {"nonce": nonce}, 200

# /api/device/auth/verify
class DeviceVerify(Resource):
    @jwt_required()
    def post(self):
        parser = reqparse.RequestParser()
        parser.add_argument("device_id", type=str, required=True)
        parser.add_argument("hash", type=str, required=True)
        args = parser.parse_args()


        user_id = get_jwt_identity()
        if is_device_rate_limited(args["device_id"], user_id):
            return {"message": "Muitas tentativas. Aguarde antes de tentar novamente."}, 429

        if args["device_id"] not in NONCES:
            return {"message": "No challenge found"}, 400
        
        nonce, ts = NONCES.pop(args["device_id"])
        if time.time() - ts > NONCE_EXPIRY:
            return {"message": "Challenge expired"}, 400

        device = DeviceModel.query.get(args["device_id"])
        if not device:
            return {"message": "Device not found"}, 404

        expected = hashlib.sha256((nonce + device.device_key_hash).encode()).hexdigest()
        if args["hash"] != expected:
            return {"message": "Invalid signature"}, 403

        # Gera JWT para o device
        token = create_access_token(
            identity=args["device_id"],
            additional_claims={"type": "device"}
        )
        return {"token": token}, 200
