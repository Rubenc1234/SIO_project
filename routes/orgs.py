
# routes/orgs.py

from flask_restful import Resource, reqparse, fields, marshal_with, abort
from models import db, OrganizationModel, UserModel, UserOrganizationRole
from flask_jwt_extended import JWTManager, jwt_required, get_jwt_identity

from utils.rsa import generate_key_pair, save_keys

org_args = reqparse.RequestParser()
org_args.add_argument('name', type=str, required=True, help='Organization name cannot be empty')

org_fields = {
    'id': fields.String,
    'name': fields.String
}

# /api/organizations/
class Organizations(Resource):
    # listar orgs do user
    @jwt_required()
    @marshal_with(org_fields)
    def get(self):
        current_user_id = get_jwt_identity()
        print(f"User autenticado: {current_user_id}")

        user = UserModel.query.filter_by(id=current_user_id).first()
        if not user:
            abort(404, message="User not found")

        orgs = [rel.organization for rel in user.organization_roles]
        return orgs
    
    # create org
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
        db.session.flush()  # Garante que o org.id está disponível antes do commit, fica pendente
        
        user = UserModel.query.filter_by(id=current_user_id).first()
        if not user:
            abort(404, message="User not found")

        # cria a relação com role admin
        relation = UserOrganizationRole(user_id=user.id, organization_id=org.id, role="admin")
        db.session.add(relation)
        db.session.commit()

        private_key = generate_key_pair()
        public_key = private_key.public_key()

        save_keys(private_key, public_key, org.id)
        
        return org, 201


add_member_args = reqparse.RequestParser()
add_member_args.add_argument('user_id', type=str, required=True, help="User ID não pode estar vazio")
add_member_args.add_argument('role', type=str, required=True, help="Role não pode estar vazia")

# /api/organizations/<org_id>/members
class OrganizationMembers(Resource):
    @jwt_required()
    def post(self, org_id):
        args = add_member_args.parse_args()

        current_user_id = get_jwt_identity()


        # Verifica se org existe
        org = OrganizationModel.query.filter_by(id=org_id).first()
        if not org:
            abort(404, message="Organização não encontrada")

        # Verifica se user autenticado tem permissão
        user_role_rel = UserOrganizationRole.query.filter_by(
            user_id=current_user_id,
            organization_id=org_id
        ).first()

        if user_role_rel.role != "admin":
            abort(403, message="Não tens permissão para adicionar membros")

        # Verifica se user existe
        user = UserModel.query.filter_by(id=args['user_id']).first()
        if not user:
            abort(404, message="Utilizador não encontrado")

        # Verifica se já é membro
        existing_rel = UserOrganizationRole.query.filter_by(
            user_id=user.id,
            organization_id=org.id
        ).first()
        if existing_rel:
            abort(409, message="Utilizador já é membro desta organização")

        # Adiciona membro (tem de existir e não ser membro ainda)
        new_rel = UserOrganizationRole(
            user_id=user.id,
            organization_id=org.id,
            role=args['role']
        )
        db.session.add(new_rel)
        db.session.commit()

        return {
            "message": f"Utilizador {user.username} adicionado à organização {org.name} como {args['role']}",
            "user_id": user.id,
            "organization_id": org.id,
            "role": args['role']
        }, 201