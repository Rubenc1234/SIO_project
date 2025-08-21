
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
