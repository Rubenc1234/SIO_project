# config.py

# tempo do token de login (em minutos)
# para testar refresh token -> 0.07
ACCESS_TOKEN_EXPIRE_MINUTES = 0.07

# ORg Roles
VALID_ROLES = ["admin", "editor", "viewer"]

# Challenges:
# Guardar nonces temporários (email -> (nonce, timestamp))
NONCES = {}
NONCE_EXPIRY = 120  # segundos

LOGIN_ATTEMPTS = {}  # email -> [timestamps]
MAX_ATTEMPTS = 5
ATTEMPT_WINDOW = 60  # segundos