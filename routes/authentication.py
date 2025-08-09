
# routes/authentication.py

from flask_restful import Resource, reqparse
from flask import jsonify
from models import UserModel
from werkzeug.security import check_password_hash
from utils.validators import validate_email
from security.jwt_utils import generate_token, generate_refresh_token
from datetime import timedelta
from config import ACCESS_TOKEN_EXPIRE_MINUTES
from flask_jwt_extended import jwt_required, get_jwt_identity, get_jwt


login_args = reqparse.RequestParser()
login_args.add_argument('email', type=str, required=True)
login_args.add_argument('password', type=str, required=True)
#login_args.add_argument('organization_id', type=str, required=True)

class Login(Resource):
    def post(self):
        args = login_args.parse_args()
        
        # Validar email
        if not validate_email(args['email']):
            return {"message": "Email inválido"}, 400
        
        user = UserModel.query.filter_by(email=args['email']).first()
        if not user or not user.check_password(args['password']):
            return {"message": "Credenciais inválidas"}, 401
        
        '''org_id = args['organization_id']
        org_role = next((role for role in user.organization_roles if role.organization_id == org_id), None)
        if not org_role:
            return {"message": "Usuário não pertence à organização informada"}, 403'''

        '''
        token = generate_token({
            "sub": user.id,
            "organization_id": user.organization_id
        })

        refresh_token = generate_token({
            "sub": user.id,
            "organization_id": user.organization_id
        }, duracao_token = timedelta(days=7))
        '''

        token = generate_token(
            identity=user.id,
            expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        )

        refresh_token = generate_refresh_token(
            identity=user.id,
        )


        return jsonify({
            "message": "Login bem-sucedido",
            "token_type": "Bearer",
            "Access_token": token,
            "Refresh_token": refresh_token
        })

from service.user_creation import create_user

register_args = reqparse.RequestParser()
register_args.add_argument('username', type=str, required=True)
register_args.add_argument('email', type=str, required=True)
register_args.add_argument('password', type=str, required=True)
#register_args.add_argument('organization_id', type=str, required=True)
#register_args.add_argument('role', type=str, required=False)

class Register(Resource):
    def post(self):
        args = register_args.parse_args()
        user = create_user(
            username=args["username"],
            email=args["email"],
            password=args["password"],
        )
        return {"message": "Utilizador registado com sucesso", "id": user.id}, 201


class Refresh(Resource):
    @jwt_required(refresh=True)
    def post(self):
        claims = get_jwt()
        current_user_id = get_jwt_identity()

        new_access_token = generate_token(
            identity=current_user_id,
            extra_data={"organization_id": claims["organization_id"]},
            expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        )

        return jsonify({
            "message": "Token atualizado",
            "Access_token": new_access_token
        })
    