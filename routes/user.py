
# routes/user.py

from flask_restful import Resource, reqparse, fields, marshal_with, abort
from models import db, UserModel, UserOrganizationRole
from utils.validators import validate_email, password_strength
from flask_jwt_extended import jwt_required, get_jwt_identity, get_jwt
from service.user_creation import create_user
from sqlalchemy.orm import joinedload
from flask import request
from utils.validators import get_user_role_in_org

user_args = reqparse.RequestParser()
user_args.add_argument('username', type=str, required=True, help='Username cannot be empty')
user_args.add_argument('email', type=str, required=True, help='Email cannot be empty')
user_args.add_argument('password', type=str, required=True, help='Senha cannot be empty')
user_args.add_argument('organization_id', type=str, required=True, help='Organization ID cannot be empty')
user_args.add_argument('role', type=str, required=False)

user_update_args = reqparse.RequestParser()
user_update_args.add_argument('username', type=str, required=False)
user_update_args.add_argument('email', type=str, required=False)
user_update_args.add_argument('password', type=str, required=False)

userFields = {
    'id': fields.String,
    'username': fields.String,
    'organization_ids': fields.List(fields.String),
}

class Users(Resource):
    @jwt_required()
    def get(self):
        current_user_id = get_jwt_identity()
        # api/users/?organization_id=org_id
        
        org_id = request.args.get('organization_id')

        if not org_id:
            return {"message": "Parâmetro 'organization_id' obrigatório"}, 400

        import re
        if not re.fullmatch(r"org-[0-9a-f]{8}", org_id):
            return {"message": "organization_id inválido"}, 400

        # Verifica se user tem papel nessa org
        role = get_user_role_in_org(current_user_id, org_id)
        if not role:
            return {"message": "User não pertence à organização informada"}, 403
        
        if role != "admin":
            abort(403, description="Apenas admins podem listar users desta organização")
        
        users = (
            UserModel.query
            .join(UserOrganizationRole)
            .filter(UserOrganizationRole.organization_id == org_id)
            .all()
        )

        result = [{
            "id": u.id,
            "username": u.username,
            "organization_id": org_id
        } for u in users]

        return result, 200
    
    @jwt_required()
    @marshal_with(userFields)
    def post(self):
        args = user_args.parse_args()

        current_user_id = get_jwt_identity()
        org_id = args["organization_id"]
        if not org_id:
            return {"message": "Parâmetro 'organization_id' obrigatório"}, 400

        # Verifica se user tem papel nessa org
        role = get_user_role_in_org(current_user_id, org_id)
        if not role:
            return {"message": "User não pertence à organização informada"}, 403
        
        if role != "admin":
            abort(403, description="Apenas admins podem listar users desta organização")

        user = create_user(
            username=args["username"],
            email=args["email"],
            password=args["password"],
            organization_id=args["organization_id"],
            role=args.get("role")
        )
        return user, 201

class User(Resource):
    @jwt_required()
    @marshal_with(userFields)
    def get(self, id):
        current_user_id = get_jwt_identity()
        
        user = UserModel.query.filter_by(id=id).first()
        if not user:
            abort(404, "User not found")
        
        # Obter IDs das orgs do user
        user_org_ids = [role.organization_id for role in UserOrganizationRole.query.filter_by(user_id=id).all()]

        # Obter orgs onde o user atual é admin
        admin_roles = UserOrganizationRole.query.filter_by(user_id=current_user_id, role='admin').all()
        admin_org_ids = [role.organization_id for role in admin_roles]

        # Se o user atual não for o próprio user E não for admin em nenhuma org do user buscado
        if current_user_id != id and not set(user_org_ids).intersection(admin_org_ids):
            abort(403, description="Acesso negado")

        return user
    
    @jwt_required()
    def patch(self, id):
        current_user_id = get_jwt_identity()

        try:
            user = UserModel.query.filter_by(id=id).first()
            if not user:
                return {"message": "Utilizador não encontrado."}, 404

            # Verifica permissão
            is_self = current_user_id == id
            # se é admin e etá numa org do user
            is_admin = any(
                role.role == "admin" and role.organization_id in user.organization_ids
                for role in UserModel.query.get(current_user_id).organization_roles
            )

            if not (is_self or is_admin):
                return {"message": "Sem permissão para editar este utilizador."}, 403

            args = user_update_args.parse_args()

            if args["username"] and args["username"] != user.username:
                if UserModel.query.filter_by(username=args["username"]).first():
                    return {"message": "Username já existe."}, 409
                user.username = args["username"]

            if args["email"] and args["email"] != user.email:
                if UserModel.query.filter_by(email=args["email"]).first():
                    return {"message": "Email já existe."}, 409
                user.email = args["email"]

            if args["password"]:
                if not password_strength(args["password"]):
                    return {"message": "A senha deve ter pelo menos 8 caracteres e conter pelo menos 1 número."}, 400
                user.set_password(args["password"])

            db.session.commit()

            from flask_restful import marshal
            return marshal(user, userFields), 200
        
        except Exception:
            return {"message": "Erro interno no servidor."}, 500

    @jwt_required()
    @marshal_with(userFields)
    def delete(self, id):
        current_user_id = get_jwt_identity()

        try:
            # Obter IDs das orgs do user
            user_org_ids = [role.organization_id for role in UserOrganizationRole.query.filter_by(user_id=id).all()]

            # Obter orgs onde o user atual é admin
            admin_roles = UserOrganizationRole.query.filter_by(user_id=current_user_id, role='admin').all()
            admin_org_ids = [role.organization_id for role in admin_roles]

            # Se o user atual não for o próprio user E não for admin em nenhuma org do user
            if current_user_id != id and not set(user_org_ids).intersection(admin_org_ids):
                return {"message": "Não tens permissão para apagar este utilizador."}, 403

            # faz tudo numa só vez, não consulta +1 vez a DB
            # ajuda a procurar todos roles, etc... para eleminar, evita cinsultas extras
            user = UserModel.query.options(joinedload(UserModel.organization_roles)).filter_by(id=id).first()
            if not user:
                return {"message": "Utilizador não encontrado."}, 404

            db.session.delete(user)
            db.session.commit()

            return {"message": "Utilizador apagado com sucesso.", "id": id}, 200
        
        except Exception as e:
            # Captura erros inesperados para não mostrar stack trace enorme
            return {"message": "Erro interno no servidor."}, 500
    

class UserRoles(Resource):
    @jwt_required()
    def get(self, id):
        current_user_id = get_jwt_identity()

        user = (
            UserModel.query
            .options(joinedload(UserModel.organization_roles).joinedload(UserOrganizationRole.organization))
            .filter_by(id=id)
            .first()
        )
        if not user:
            abort(404, "User not found")
        
        # Obtem org_ids do user alvo
        user_org_ids = [role.organization_id for role in user.organization_roles]

        # Obtem roles do user atual que sejam admin em qualquer org do user alvo
        admin_roles = UserOrganizationRole.query.filter(
            UserOrganizationRole.user_id == current_user_id,
            UserOrganizationRole.role == 'admin',
            UserOrganizationRole.organization_id.in_(user_org_ids)
        ).all()

        if current_user_id != id and not admin_roles:
            abort(403, "Apenas admins e próprio user podem ver os papéis do user")


        roles_info = [
            {
                "organization_id": role.organization_id,
                "organization_name": role.organization.name,
                "role": role.role
            }
            for role in user.organization_roles
        ]

        return {"user_id": id, "roles": roles_info}, 200