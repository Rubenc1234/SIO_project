from functools import wraps
from flask_restful import Resource, reqparse
from flask import jsonify
from models import UserModel, GroupModel, db
from datetime import timedelta
from flask_jwt_extended import jwt_required, get_jwt_identity, get_jwt
import hashlib
from flask import request
from utils.validators import validate_device_key
from routes.devices import authenticate_org

# POST /orgs/{org_id}/groups -> cria grupo -> DONE

# GET /orgs/{org_id}/groups -> lista grupos -< DONE

# PATCH /orgs/{org_id}/groups/{group_id} -> renomeia grupo -> DONE

# DELETE /orgs/{org_id}/groups/{group_id} -> remove grupo e devices associados (-> DONE

# Adicionar/remover device de um grupo...

group_creation_args = reqparse.RequestParser()
group_creation_args.add_argument('name', type=str, required=True, help='Group name cannot be empty')

class Group(Resource):
    @authenticate_org(['admin', 'editor', 'viewer'])
    # listar devices, todos podem...(role e mesma org)
    def get(self, org_id):
        user_id = get_jwt_identity()
        user = UserModel.query.get(user_id)
        if not user:
            return {"message": "User not found"}, 404
        
        orgs_lst = [rel.organization for rel in user.organization_roles]
        if not orgs_lst:
            return {"message": "User não pertence a nenhuma organização"}, 403
        
        if org_id not in [org.id for org in orgs_lst]:
            return {"message": "User não pertence à organização informada"}, 403

        groups = GroupModel.query.filter_by(org_id=org_id).all()
        return [group.to_dict() for group in groups], 200


    # criar group
    @authenticate_org(['admin', 'editor'])
    def post(self, org_id):
        args = group_creation_args.parse_args()
        name = args.get('name')
        if not name:
            return {"message": "Name is required"}, 400
        
        # Verificar se já existe um grupo com o mesmo nome na organização
        existing_group = GroupModel.query.filter_by(org_id=org_id, name=name).first()
        if existing_group:
            return {"message": "Group with this name already exists"}, 409
        
        group_name = name
        new_group = GroupModel(name=group_name, org_id=org_id)
        db.session.add(new_group)
        db.session.commit()
        
        return new_group.to_dict(), 201

group_update_args = reqparse.RequestParser()
group_update_args.add_argument('name', type=str, required=True, help='Group name cannot be empty')

class Groups(Resource):
    @authenticate_org(['admin', 'editor'])
    def patch(self, org_id, group_id):
        args = group_update_args.parse_args()
        name = args.get('name')
        if not name:
            return {"message": "Name is required"}, 400
        
        group = GroupModel.query.filter_by(id=group_id, org_id=org_id).first()
        if not group:
            return {"message": "Group not found"}, 404
        
        group.name = name
        db.session.commit()
        
        return group.to_dict(), 200

    @authenticate_org('admin')
    def delete(self, org_id, group_id):
        group = GroupModel.query.filter_by(id=group_id, org_id=org_id).first()
        if not group:
            return {"message": "Group not found"}, 404
        
        db.session.delete(group)
        db.session.commit()
        
        return {"message": "Group deleted successfully"}, 204