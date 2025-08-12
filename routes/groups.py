from functools import wraps
from flask_restful import Resource, reqparse
from flask import jsonify
from models import UserModel, DeviceModel, db
from datetime import timedelta
from flask_jwt_extended import jwt_required, get_jwt_identity, get_jwt
import hashlib
from flask import request
from utils.validators import validate_device_key

# POST /orgs/{org_id}/groups → cria grupo

# GET /orgs/{org_id}/groups → lista grupos

# PATCH /orgs/{org_id}/groups/{group_id} → renomeia grupo

# DELETE /orgs/{org_id}/groups/{group_id} → remove grupo e devices associados (opcional)

# Adicionar/remover device de um grupo.