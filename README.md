# SDCS - Secure Device Configuration Service

**Aluno:** Ruben
**nmec:** 114190
**Projeto:** Special Season / SIO-2425  

Este projeto implementa um **serviço centralizado de configuração segura para dispositivos**, com suporte a multi-tenancy, versionamento de configuração (ConfigSets), armazenamento imutável de blobs, controle de acesso baseado em roles e ACLs, e autenticação de utilizadores e dispositivos.

---

## 1. Requisitos

- Python 3.11+
- pip  
- SQLite (default, usado para testes)
- OpenSSL (para geração de chaves)

---

## 2. Setup do Ambiente

1. Criar e ativar o ambiente virtual:

```bash
python3 -m venv venv
source venv/bin/activate  # Linux/macOS
venv\Scripts\activate     # Windows
```

2. Instalar dependencias:

```bash
pip install -r requirements.txt
```

3. Criar Banco de Dados:

```bash
python3 create_db.py
```

4. Variàveis de ambiente:

```
# ambiente.env
BLOB_MASTER_KEY=<64 caracteres hex>
SECRET_KEY=<chave_secret_para_jwt>
```

5. Gerar chaves para TLS (self-signed):

```bash
openssl req -x509 -newkey rsa:4096 -keyout key.pem -out cert.pem -days 365 -nodes
```


5. Testes automáticos:

> **Nota:** (nao esquecer de ter ambiente virtual ativo...) 

> **Nota:** 1o teste demora um pouco, então noutro terminal pode-se ir testando os outros testes

> **Nota:** no config.py mudar o ACCESS_TOKEN_EXPIRE_MINUTES para 0.07 para o teste de expiração do token (só neste teste !!!)

```bash
python3 app.py                          # iniciar API
```

```bash
python3 -m testes.test_flow             # funcionalidades gerais
python3 -m testes.test_challenge        # brute force login
python3 -m testes.test_device_challenge # brute force device
python3 -m testes.test_expire_token     # refresh token / expiração
```

---

# Estrutura do projeto

```
sio-2425-special-project-Rubenc1234/
├── app.py                  # Inicialização da API Flask
├── models.py               # Definição das tabelas (SQLAlchemy)
├── config.py               # Configurações (token, roles, nonces, login attempts)
├── create_db.py            # Criação inicial do banco de dados
├── requirements.txt        # Dependências
├── utils/                  
│   ├── rsa.py              # Gera e salva chaves RSA
│   ├── crypto.py           # Criptografia e decriptação de dados
│   └── validators.py       # Validações de email, senha, login attempts
├── service/
│   ├── user_creation.py    # Criar User
│   └── config_creation.py  # Criar ConfigSets
├── security/               
│   └── jwt_utils.py        # Geração de access/refresh tokens
├── routes/                 
│   ├── user.py             # CRUD de utilizadores com roles e permissões
│   └── ...                 # Outros endpoints (blobs, configsets, etc)
├── blobs_storage/          # Armazenamento local de blobs (content-addressable)
├── keys/                   
│   └── Org_id/             # Chaves RSA das Orgs
└── testes/                 
│   ├── helper/             
│   ├── test_flow           # Script principal de testes
│   └── ...                 # mais testes
└── TopPassLists/           # listas de passes comuns, nomeadas por comprimento
    ├── pwned_8.txt
    ├── pwned_9.txt
    ├── pwned_10.txt
    └── ...
```
> **Nota:** A pasta `helper` contém funções que envolvem requests HTTP, como login, criação de utilizadores ou dispositivos, e retornam respostas prontas para os testes, evitando repetição de código.

---

# Endpoints

| Recurso                   | Endpoint                                                                      | Método           |
| ------------------------- | ----------------------------------------------------------------------------- | ---------------- |
| Users                     | `/api/users/`                                                                 | GET/POST         |
| User                      | `/api/users/<id>`                                                             | GET/PATCH/DELETE |
| Organizações              | `/api/organizations/`                                                         | GET/POST         |
| Membros da Org            | `/api/organizations/<org_id>/members`                                         | POST             |
| Login                     | `/api/auth/login`                                                             | POST             |
| Refresh Token             | `/api/auth/refresh`                                                           | POST             |
| Registro                  | `/api/auth/register`                                                          | POST             |
| User Challenge            | `/api/auth/challenge`                                                         | POST             |
| Device Challenge          | `/api/device/auth/challenge`                                                  | POST             |
| Device Verify             | `/api/device/auth/verify`                                                     | POST             |
| Devices                   | `/api/auth/orgs/<org_id>/devices`                                             | GET/POST         |
| Device específico         | `/api/auth/orgs/<org_id>/devices/<device_id>`                                 | GET/DELETE/PATCH |
| Groups                    | `/api/auth/orgs/<org_id>/groups`                                              | POST/GET         |
| Group específico          | `/api/auth/orgs/<org_id>/groups/<group_id>`                                   | PATCH/DELETE     |
| Devices em Group          | `/api/auth/orgs/<org_id>/groups/<group_id>/devices`                           | POST             |
| Device específico em Group| `/api/auth/orgs/<org_id>/groups/<group_id>/devices/<device_id>`               | DELETE           |
| Blobs                     | `/api/auth/orgs/<org_id>/blobs/`                                              | POST             |
| Blob específico           | `/api/auth/orgs/<org_id>/blobs/<blob_id>`                                     | GET              |
| ConfigSets                | `/api/auth/orgs/<org_id>/configset`                                           | POST             |
| ConfigSet List            | `/api/auth/orgs/<org_id>/configsets/<configset_id>`                           | GET              |
| ConfigSet Version         | `/api/auth/orgs/<org_id>/configsets/<configset_id>/versions`                  | POST             |
| ConfigSet Version Detalhe | `/api/auth/orgs/<org_id>/configsets/<configset_id>/versions/<version_num>`    | GET              |
| ACLs ConfigSet            | `/api/auth/orgs/<org_id>/configsets/<configset_id>/acls`                      | POST             |

---