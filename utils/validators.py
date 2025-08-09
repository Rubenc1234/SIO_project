
# utils/validators.py

import re

def validate_email(email: str) -> bool:
    regex = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    return re.match(regex, email) is not None

def password_strength(password: str) -> bool:
    return len(password) >= 8 and any(c.isdigit() for c in password)
