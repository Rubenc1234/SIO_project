
# routes/user.py

from flask_restful import Resource, reqparse, fields, marshal_with, abort
from models import db, UserModel
from utils.validators import validate_email, password_strength
from flask_jwt_extended import JWTManager, jwt_required, get_jwt_identity
from service.user_creation import create_user

user_args = reqparse.RequestParser()
user_args.add_argument('username', type=str, required=True, help='Username cannot be empty')
user_args.add_argument('email', type=str, required=True, help='Email cannot be empty')
user_args.add_argument('password', type=str, required=True, help='Senha cannot be empty')
user_args.add_argument('organization_id', type=str, required=True, help='Organization ID cannot be empty')
user_args.add_argument('role', type=str, required=False)

# evitar expor muitos dados
userFields = {
    'id': fields.String,
    'username': fields.String,
    # 'email': fields.String,
    # 'role': fields.String,
    'organization_id': fields.String
}

class Users(Resource):
    @jwt_required()
    @marshal_with(userFields)
    def get(self):
        current_user = get_jwt_identity()
        print(f"User autenticado: {current_user}")
        users = UserModel.query.all()
        return users
    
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
        current_user = get_jwt_identity()
        print(f"User autenticado: {current_user}")

        user = UserModel.query.filter_by(id=id).first()

        if not user:
            abort(404, "User not found")
        return user
    
    @jwt_required()
    def patch(self, id):
        current_user = get_jwt_identity()
        print(f"User autenticado: {current_user}")

        args = user_args.parse_args()

        user = UserModel.query.filter_by(id=id).first()

        if not user:
            abort(404, "User not found")
        
        # Atualizar apenas se o campo foi passado
        if args["username"] and args["username"] != user.username:
            if UserModel.query.filter_by(username=args["username"]).first():
                abort(409, message="Username já existe")
            user.username = args["username"]
        
        if args["email"] and args["email"] != user.email:
            if UserModel.query.filter_by(email=args["email"]).first():
                abort(409, message="Email já existe")
            user.email = args["email"]

        if args["role"]:
            user.role = args["role"]
        
        if args["organization_id"]:
            user.organization_id = args["organization_id"]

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
        current_user = get_jwt_identity()
        print(f"User autenticado: {current_user}")

        user = UserModel.query.filter_by(id=id).first()

        if not user:
            abort(404, "User not found")

        db.session.delete(user)
        db.session.commit()

        return user, 200