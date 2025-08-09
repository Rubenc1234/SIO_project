
# security/jwt_utils.py

from flask_jwt_extended import create_access_token, create_refresh_token

def generate_token(identity, extra_data=None, expires_delta=None):
    return create_access_token(
        identity=identity,
        additional_claims=extra_data or {},
        expires_delta=expires_delta
    )

def generate_refresh_token(identity, extra_data=None):
    return create_refresh_token(
        identity=identity,
        additional_claims=extra_data or {}
    )


'''
import jwt
from datetime import datetime, timedelta, timezone
from config import ACCESS_TOKEN_EXPIRE_MINUTES, SECRET_KEY

def generate_token(payload: dict, duracao_token = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)):
    payload['exp'] = datetime.now(timezone.utc) + duracao_token
    return jwt.encode(payload, SECRET_KEY, algorithm='HS256')

def decode_token(token: str):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None
'''

