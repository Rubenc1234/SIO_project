
# routes/authentication.py

from flask_restful import Resource, reqparse
from flask import jsonify
from models import UserModel
#from werkzeug.security import check_password_hash
from utils.validators import validate_email
from security.jwt_utils import generate_token, generate_refresh_token
from datetime import timedelta
from config import ACCESS_TOKEN_EXPIRE_MINUTES, BLOCKED, MIN_LOGIN_TIME
from flask_jwt_extended import jwt_required, get_jwt_identity, get_jwt
from config import NONCES, NONCE_EXPIRY
import hashlib
from flask import request
import os
import time
from utils.validators import is_rate_limited
from utils.validators import cleanup_nonces

# /api/auth/challenge
class Challenge(Resource):
    def post(self):
        cleanup_nonces()
        data = request.get_json()
        email = data.get("email")
        if not email or not validate_email(email):
            return {"message": "Email inválido"}, 400

        user = UserModel.query.filter_by(email=email).first()
        if not user:
            return {"message": "Algo correu mal"}, 404

        # Gera string aleatória em hex
        nonce = os.urandom(16).hex()
        NONCES[email] = (nonce, time.time())
        return {"nonce": nonce}, 200


login_challenge_args = reqparse.RequestParser()
login_challenge_args.add_argument('email', type=str, required=True)
login_challenge_args.add_argument('password', type=str, required=True)
login_challenge_args.add_argument('nonce', type=str, required=True)

# /api/auth/login
class Login(Resource):
    def post(self):
        start_time = time.time()  # início do cálculo do timing
        cleanup_nonces()
        args = login_challenge_args.parse_args()
        print("DEBUG LOGIN DATA:", args)

        email = args["email"]
        nonce = args["nonce"]
        password = args["password"]

        # Rate limiting
        if is_rate_limited(email):
            elapsed = time.time() - start_time
            if elapsed < MIN_LOGIN_TIME:
                time.sleep(MIN_LOGIN_TIME - elapsed)
            remaining = 0
            if email in BLOCKED:
                remaining = max(0, int(BLOCKED[email] - time.time()))
            return {
                "message": "Muitas tentativas. Tente novamente mais tarde.",
                "blocked_seconds": remaining
            }, 429

        # Pega e remove nonce (uso único)
        nonce_info = NONCES.pop(email, None)
        if not nonce_info or nonce_info[0] != nonce:
            elapsed = time.time() - start_time
            if elapsed < MIN_LOGIN_TIME:
                time.sleep(MIN_LOGIN_TIME - elapsed)
            return {"message": "Challenge inválido ou expirado"}, 400
        if time.time() - nonce_info[1] > NONCE_EXPIRY:
            elapsed = time.time() - start_time
            if elapsed < MIN_LOGIN_TIME:
                time.sleep(MIN_LOGIN_TIME - elapsed)
            return {"message": "Challenge expirado"}, 400

        user = UserModel.query.filter_by(email=email).first()
        if not user:
            elapsed = time.time() - start_time
            if elapsed < MIN_LOGIN_TIME:
                time.sleep(MIN_LOGIN_TIME - elapsed)
            return {"message": "Algo correu mal com o login"}, 404

        # Verifica senha
        if not user.check_password(password):
            elapsed = time.time() - start_time
            if elapsed < MIN_LOGIN_TIME:
                time.sleep(MIN_LOGIN_TIME - elapsed)
            return {"message": "Credenciais inválidas"}, 401

        # Gera tokens JWT
        token = generate_token(
            identity=user.id,
            expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        )
        refresh_token = generate_refresh_token(identity=user.id)

        # Garante tempo mínimo
        elapsed = time.time() - start_time
        if elapsed < MIN_LOGIN_TIME:
            time.sleep(MIN_LOGIN_TIME - elapsed)

        return {
            "message": "Login bem-sucedido",
            "token_type": "Bearer",
            "Access_token": token,
            "Refresh_token": refresh_token
        }, 200

    

from service.user_creation import create_user

register_args = reqparse.RequestParser()
register_args.add_argument('username', type=str, required=True)
register_args.add_argument('email', type=str, required=True)
register_args.add_argument('password', type=str, required=True)
#register_args.add_argument('organization_id', type=str, required=True)
#register_args.add_argument('role', type=str, required=False)

# /api/auth/register
class Register(Resource):
    def post(self):
        args = register_args.parse_args()
        user = create_user(
            username=args["username"],
            email=args["email"],
            password=args["password"],
        )
        return {"message": "Utilizador registado com sucesso", "id": user.id}, 201


# /api/auth/refresh
class Refresh(Resource):
    @jwt_required(refresh=True)
    def post(self):
        claims = get_jwt()
        current_user_id = get_jwt_identity()

        new_access_token = generate_token(
            identity=current_user_id,
            expires_delta=timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
        )

        return jsonify({
            "message": "Token atualizado",
            "Access_token": new_access_token
        })
