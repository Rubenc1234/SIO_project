
# routes/orgs.py

from flask_restful import Resource, reqparse, fields, marshal_with, abort
from models import db, OrganizationModel
from flask_jwt_extended import JWTManager, jwt_required, get_jwt_identity

org_args = reqparse.RequestParser()
org_args.add_argument('name', type=str, required=True, help='Organization name cannot be empty')

org_fields = {
    'id': fields.String,
    'name': fields.String
}

class Organizations(Resource):
    @jwt_required()
    @marshal_with(org_fields)
    def get(self):
        current_user = get_jwt_identity()
        print(f"User autenticado: {current_user}")

        return OrganizationModel.query.all()
    
    @jwt_required()
    @marshal_with(org_fields)
    def post(self):
        current_user_id = get_jwt_identity()
        print(f"User autenticado: {current_user_id}")
        
        args = org_args.parse_args()
        if OrganizationModel.query.filter_by(name=args['name']).first():
            abort(409, message="Organization name already exists")
        
        # Cria a org
        org = OrganizationModel(name=args['name'])
        db.session.add(org)
        db.session.flush()  # Garante que o org.id está disponível antes do commit
        
        # Atualiza o utilizador autenticado para ser admin dessa org
        from models import UserModel
        user = UserModel.query.filter_by(id=current_user_id).first()
        if not user:
            abort(404, message="User not found")
        
        user.organization_id = org.id
        user.role = "admin"
        
        db.session.commit()
        
        return org, 201