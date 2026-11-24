# Testes

`test_key_storage.py` verifica cifragem, integridade, vínculo ao usuário e gravação sem texto puro (RF02). `test_registration.py` verifica o cadastro, o hash Argon2id, o par RSA-3072 e a persistência cifrada (RF01). `test_authentication.py` verifica senha correta/incorreta, resposta genérica, posse e revogação da chave, além de falha de integridade do envelope AES-GCM (RF07). `test_signing.py` verifica o carimbo na página final, a assinatura CMS/RSA-PSS incorporada ao PDF por append, sua invalidação após alteração de um byte coberto e a ausência de gravação quando a autenticação ou o PDF falham (RF10/RF03). Os testes de consulta e validação de assinaturas recebidas virão com RF04/RF06.

