
# routes/user.py

from flask_restful import Resource, reqparse, fields, marshal_with, abort
from models import db, UserModel, UserOrganizationRole
from utils.validators import validate_email, password_strength
from flask_jwt_extended import jwt_required, get_jwt_identity, get_jwt
from service.user_creation import create_user
from sqlalchemy.orm import joinedload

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
        claims = get_jwt()
        current_org_id = claims.get("organization_id")
        if not current_org_id:
            return {"message": "Organização não informada no token"}, 400

        # Buscar todos users que pertencem a essa org:
        users = (
            UserModel.query
            .join(UserOrganizationRole)
            .filter(UserOrganizationRole.organization_id == current_org_id)
            .all()
        )

        # Montar lista simples para responder:
        result = []
        for user in users:
            result.append({
                "id": user.id,
                "username": user.username,
                "organization_id": current_org_id
            })

        return result, 200
    
    @jwt_required()
    @marshal_with(userFields)
    def post(self):
        args = user_args.parse_args()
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
        
        # Validar se current_user pode ver este user
        # Exemplo: permitir só se for o próprio user ou estiver na mesma organização
        # Aqui só estou a permitir o próprio user
        if current_user_id != id:
            abort(403, "Acesso negado")

        return user
    
    @jwt_required()
    def patch(self, id):
        current_user_id = get_jwt_identity()
        claims = get_jwt()

        user = UserModel.query.filter_by(id=id).first()
        if not user:
            abort(404, "User not found")

        # Verifica se é o próprio ou admin na org de destino
        is_self = current_user_id == id
        is_admin = any(
            role.role == "admin" and role.organization_id in user.organization_ids
            for role in UserModel.query.get(current_user_id).organization_roles
        )

        if not (is_self or is_admin):
            abort(403, "Sem permissão para editar este utilizador")

        args = user_update_args.parse_args()

        if args["username"] and args["username"] != user.username:
            if UserModel.query.filter_by(username=args["username"]).first():
                abort(409, message="Username já existe")
            user.username = args["username"]

        if args["email"] and args["email"] != user.email:
            if UserModel.query.filter_by(email=args["email"]).first():
                abort(409, message="Email já existe")
            user.email = args["email"]

        if args["password"]:
            if not password_strength(args["password"]):
                return {"message": "A senha deve ter pelo menos 8 caracteres e conter pelo menos 1 número."}, 400
            user.set_password(args["password"])

        db.session.commit()

        from flask_restful import marshal
        return marshal(user, userFields), 200

    @jwt_required()
    @marshal_with(userFields)
    def delete(self, id):
        current_user_id = get_jwt_identity()

        # Apenas admin ou próprio user pode apagar - implementar validação
        if current_user_id != id:
            abort(403, "Só podes apagar o teu próprio 'perfil'")

        user = UserModel.query.options(joinedload(UserModel.organization_roles)).filter_by(id=id).first()
        if not user:
            abort(404, "User not found")

        db.session.delete(user)
        db.session.commit()

        return {"message": "User deleted", "id": id}, 200
    

class UserRoles(Resource):
    @jwt_required()
    def get(self, id):
        user = (
            UserModel.query
            .options(joinedload(UserModel.organization_roles).joinedload(UserOrganizationRole.organization))
            .filter_by(id=id)
            .first()
        )
        if not user:
            abort(404, "User not found")

        roles_info = [
            {
                "organization_id": role.organization_id,
                "organization_name": role.organization.name,
                "role": role.role
            }
            for role in user.organization_roles
        ]

        return {"user_id": id, "roles": roles_info}, 200