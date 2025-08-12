# routes/devices.py

from functools import wraps
from flask_restful import Resource, reqparse
from flask import jsonify
from models import UserModel, DeviceModel, db
from datetime import timedelta
from config import ACCESS_TOKEN_EXPIRE_MINUTES
from flask_jwt_extended import jwt_required, get_jwt_identity, get_jwt
from config import NONCES, NONCE_EXPIRY
import hashlib
from flask import request
from utils.validators import validate_device_key

device_creation_args = reqparse.RequestParser()
device_creation_args.add_argument('device_key', type=str, required=True, help='Device key cannot be empty')


def authenticate_org(roles_required):
    if not isinstance(roles_required, list):
        roles_required = [roles_required]  # garante que é lista mesmo se passar string

    def decorator(f):
        @wraps(f)
        @jwt_required()
        def wrapper(*args, **kwargs):
            user_id = get_jwt_identity()
            org_id = kwargs.get('org_id')
            user = UserModel.query.get(user_id)
            if not user:
                return {"message": "User not found"}, 404
            
            orgs_lst = [rel.organization for rel in user.organization_roles]
            if not orgs_lst:
                return {"message": "User não pertence a nenhuma organização"}, 403
            
            if org_id not in [org.id for org in orgs_lst]:
                return {"message": "User não pertence à organização informada"}, 403

            user_roles = [rel.role for rel in user.organization_roles if rel.organization_id == org_id]
            if not any(role in user_roles for role in roles_required):
                return {"message": f"User needs one of the following roles: {', '.join(roles_required)}"}, 403

            return f(*args, **kwargs)
        return wrapper
    return decorator




# criar e listar devices
# /api/auth/orgs/{org_id}/devices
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
        
        # Verifica se já existe um device com essa chave
        device_key_hash = hashlib.sha256(device_key.encode()).hexdigest()
        existing_device = DeviceModel.query.filter_by(device_key_hash=device_key_hash, org_id=org_id).first()
        if existing_device: 
            return {"message": "Device já existe com essa chave"}, 409
        
        # Cria o novo device
        new_device = DeviceModel(device_key_hash=hashlib.sha256(device_key.encode()).hexdigest(), org_id=org_id)
        db.session.add(new_device)
        db.session.commit()
        return {"message": "Device criado com sucesso", "device_id": new_device.id}, 201


device_update_args = reqparse.RequestParser()
device_update_args.add_argument('device_key', type=str, required=False, help='Device key optional for update')


# ver detalhes do device, eleminar e editar
# /api/auth/orgs/{org_id}/devices/{device_id}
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
            
            new_device_key_hash = hashlib.sha256(new_device_key.encode()).hexdigest()
            existing_device = DeviceModel.query.filter_by(device_key_hash=new_device_key_hash, org_id=org_id).first()
            if existing_device and existing_device.id != device.id:
                return {"message": "Já existe um device com essa chave"}, 409
            
            device.device_key_hash = new_device_key_hash
        
        db.session.commit()
        return {"message": "Device atualizado com sucesso", "device_id": device.id}, 200