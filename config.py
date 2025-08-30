# config.py

# cada  login demora pelo menos 0.5
MIN_LOGIN_TIME = 0.5

# tempo do token de login (em minutos)
# para testar test_expire_token substituir por -> 0.07
ACCESS_TOKEN_EXPIRE_MINUTES = 60

# ORg Roles
VALID_ROLES = ["admin", "editor", "viewer"]

# Challenges:
# Guardar nonces temporários (email -> (nonce, timestamp))
NONCES = {}
NONCE_EXPIRY = 60 # segundos

LOGIN_ATTEMPTS = {}         # email -> [timestamps]
MAX_ATTEMPTS = 5
ATTEMPT_WINDOW = 60         # segundos
BLOCKED = {} 

DEVICE_ATTEMPTS = {}        # { device_id: [(timestamp1), (timestamp2), ...] }
DEVICE_RATE_LIMIT = 5       # número máximo de tentativas
DEVICE_RATE_WINDOW = 60     # em segundos (ex: 5 tentativas por minuto)
DEVICE_TEMP_BLOCK = 900     # 15 minutos de bloqueio
DEVICE_MAX_FAILS = 50       # limite total para bloqueio permanente
DEVICE_BLOCKED = {}         # { device_id: unblock_time or "permanent" }
DEVICE_FAIL_COUNT = {}      # { device_id: total_fails }

ATTACK_LOG = []