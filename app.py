'''
python -m venv venv
source venv/bin/activate
pip install flask flask_sqlalchemy flask_migrate bcrypt pyjwt cryptography
pip install flask_restful
pip install python-jose
pip install flask-jwt-extended
pip3 install requests
pip install python-dotenv
...ver requirements...
'''

# app.py
import os
from flask import Flask
from models import db
from flask_restful import Api
from routes.acls import ConfigSetAcls
from routes.configSet import ConfigGetUpdate, ConfigSetCreation, ConfigSetList, ConfigSetUpdate
from routes.user import Users, User
from routes.orgs import Organizations, OrganizationMembers
from routes.authentication import Login, Refresh, Register, Challenge
from flask_jwt_extended import JWTManager
#from config import SECRET_KEY
from routes.devices import Device, DeviceChallenge, DeviceVerify, Devices
from routes.groups import Group, Groups, GroupDevice, GroupDevices
from routes.blobs import Blob, Blobs

from dotenv import load_dotenv

load_dotenv("ambiente.env") 

# MASTER_KEY por org (32 bytes, 64 caracteres HEX) -> openssl rand -hex 32
MASTER_KEY_HEX = os.environ.get("BLOB_MASTER_KEY")
if not MASTER_KEY_HEX:
    raise RuntimeError("BLOB_MASTER_KEY not set in environment.")
MASTER_KEY = bytes.fromhex(MASTER_KEY_HEX)
if len(MASTER_KEY) != 32:
    raise RuntimeError("BLOB_MASTER_KEY must be 32 bytes (256 bits) in hex.")

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///database.db"
# app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

app.config["JWT_SECRET_KEY"] = os.environ.get("SECRET_KEY")
jwt = JWTManager(app)


db.init_app(app)
api = Api(app)

# endpoints (devia organizar isto ...)
# user.py
api.add_resource(Users, '/api/users/')
api.add_resource(User, '/api/users/<string:id>')
# Nota: foi removido, mas deixo para dps se quiser fazer algo...(lista roles de um user)
# api.add_resource(UserRoles, "/api/users/<string:id>/roles")

# Orgs.py
api.add_resource(Organizations, '/api/organizations/')
api.add_resource(OrganizationMembers, '/api/organizations/<string:org_id>/members')

# authentication.py
api.add_resource(Login, '/api/auth/login')
api.add_resource(Refresh, '/api/auth/refresh')
api.add_resource(Register, '/api/auth/register')
api.add_resource(Challenge, '/api/auth/challenge')

# devices.py
api.add_resource(Device, '/api/auth/orgs/<string:org_id>/devices')
api.add_resource(Devices, '/api/auth/orgs/<string:org_id>/devices/<string:device_id>')
# Auth devices
api.add_resource(DeviceChallenge, '/api/device/auth/challenge')
api.add_resource(DeviceVerify, '/api/device/auth/verify')

# groups.py
api.add_resource(Group, "/api/auth/orgs/<string:org_id>/groups")
api.add_resource(Groups, "/api/auth/orgs/<string:org_id>/groups/<string:group_id>")

api.add_resource(GroupDevice, "/api/auth/orgs/<string:org_id>/groups/<string:group_id>/devices")
api.add_resource(GroupDevices, "/api/auth/orgs/<string:org_id>/groups/<string:group_id>/devices/<string:device_id>")

# blobs.py
api.add_resource(Blob, "/api/auth/orgs/<string:org_id>/blobs/<string:blob_id>")
api.add_resource(Blobs, "/api/auth/orgs/<string:org_id>/blobs/")

# configSet.py
api.add_resource(ConfigSetCreation, "/api/auth/orgs/<string:org_id>/configset")
api.add_resource(ConfigSetList, "/api/auth/orgs/<string:org_id>/configsets/<string:configset_id>")
api.add_resource(ConfigSetUpdate, "/api/auth/orgs/<string:org_id>/configsets/<string:configset_id>/versions")
api.add_resource(ConfigGetUpdate, "/api/auth/orgs/<string:org_id>/configsets/<string:configset_id>/versions/<string:version_num>")

# acls.py
api.add_resource(ConfigSetAcls, "/api/auth/orgs/<string:org_id>/configsets/<string:configset_id>/acls")


@app.route('/')
def home():
    return '<h1> hello world </h1>'

if __name__ == '__main__':
    # openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes
    app.run(debug=True, ssl_context=('cert.pem', 'key.pem'))
    #app.run(debug=True)