# sio-2425-special-project-Rubenc1234


0º ambiente virtual -> tem o requirements.txt

1º rodar create_db.py para criar DB

2º criar dummy data (thunder Client)
(dps usar script python para isso, etc..., com comandos, etc...) !!! -> necessario !!!

(quando for mudar o numero de XXXX de 8 para 4, ir o usera.py mudar uma verificaçao) -> DONE !!!
(veriifcar funçao GET do UserRoles)
(criar testes para refresh_token)

Em produção, o ideal é guardar nonces num store com TTL nativo (Redis) e não num dicionário em memória (escala, multi-processo, reinícios, etc.). -> Clean dos Nonces

jwt protege rotas -> token -> verificaçao

Falta:

1. Devices e Device Auth -> DONE !!!
Implementar o CRUD de devices (dev-XXXX) e grupos. -> DONE
Implementar autenticação de devices (ex: challenge-response com device_key). -> DONE

2. Blobs e Content-Addressable Storage
Implementa endpoints para upload/download de blobs (ficheiros), identificados por hash (SHA-256).
Garante que blobs são imutáveis e encriptados em disco.

 Resumo do que falta:

    Separar chave do blob da chave da org (cada blob tem AES key própria)   -> DONE
    Implementar BlobUserKeyModel para gestão de chaves por user             -> DONE
    Versionamento real de blobs com hash próprio por versão -> ConfigSet
    Estrutura de pastas por org + sharding -> n vou ter muita coisa, só testes
    Testes multi-user, revogação, rollback -> ele ve pelos roles, dps posso criar algo para retirar, quanto tiver acls, rollback maybe...ignorar por agora !!!

3. ConfigSets e Versionamento -> DONE !!!
Implementa ConfigSets: agrupamento de blobs, versao por, hash chain, assinatura.
Endpoints para criar/listar versões, associar a grupos/devices.

4. ACLs (Access Control Lists) -> Começar a tratar !!!
Implementar ACLs para ConfigSets (controlo fino de permissões por user/role/device).
Endpoints para gerir regras de ACL.

5. Testes e Documentação
Criar testes automáticos para devices, blobs, configsets, ACLs.
Atualizar o README com exemplos de uso.

Resumo da ordem:
Blobs
ConfigSets
ACLs
Testes/documentação