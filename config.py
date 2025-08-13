# config.py

ACCESS_TOKEN_EXPIRE_MINUTES = 60
SECRET_KEY = "super-secret-key"  # usar variáveis de ambiente dps ...

# ORg Roles
VALID_ROLES = ["admin", "editor", "viewer"]

# Challenges:
# Guardar nonces temporários (email -> (nonce, timestamp))
NONCES = {}
NONCE_EXPIRY = 120  # segundos

LOGIN_ATTEMPTS = {}  # email -> [timestamps]
MAX_ATTEMPTS = 5
ATTEMPT_WINDOW = 60  # segundos