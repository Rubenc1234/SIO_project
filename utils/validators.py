
# utils/validators.py

import re

def validate_email(email: str) -> bool:
    regex = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    return re.match(regex, email) is not None

def password_strength(password: str) -> bool:
    return len(password) >= 8 and any(c.isdigit() for c in password)

from models import UserModel, UserOrganizationRole

def get_user_role_in_org(user_id: str, organization_id: str) -> str | None:
    """
    Retorna o role do user numa organização específica,
    ou None se não existir associação.
    """
    role = UserOrganizationRole.query.filter_by(
        user_id=user_id,
        organization_id=organization_id
    ).first()
    
    if role:
        return role.role
    return None
