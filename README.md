# sio-2425-special-project-Rubenc1234


0º ambiente virtual -> tem o requirements.txt

1º rodar create_db.py para criar DB

2º criar dummy data (thunder Client)
(dps usar script python para isso, etc..., com comandos, etc...) !!! -> necessario !!!

importante:

1. Devices e Device Auth
Implementa o CRUD de devices (dev-XXXX) e grupos. -> +-
Implementa autenticação de devices (ex: challenge-response com device_key).
Isto permite testar o fluxo multi-tenant completo (users, orgs, devices).
2. Blobs e Content-Addressable Storage
Implementa endpoints para upload/download de blobs (ficheiros), identificados por hash (SHA-256).
Garante que blobs são imutáveis e encriptados em disco.
3. ConfigSets e Versionamento
Implementa ConfigSets: agrupamento de blobs, versionamento, hash chain, assinatura.
Endpoints para criar/listar versões, associar a grupos/devices.
4. ACLs (Access Control Lists)
Implementa ACLs para ConfigSets (controlo fino de permissões por user/role/device).
Endpoints para gerir regras de ACL.
5. Testes e Documentação
Cria testes automáticos para devices, blobs, configsets, ACLs.
Atualiza o README com exemplos de uso.

Resumo da ordem sugerida:
Devices (inclui autenticação)
Blobs
ConfigSets
ACLs
Testes/documentação