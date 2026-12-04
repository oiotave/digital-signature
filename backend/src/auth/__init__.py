"""
Cadastro e autorização de chave para assinatura.

registration.py cadastra usuários e gera automaticamente um par RSA-3072.
A senha recebe hash Argon2id; a chave privada gerada em memória segue para o
armazenamento cifrado. Seu comando de terminal solicita a senha sem
incluí-la na linha de comando ou no histórico do shell.

authentication.py verifica a senha e seleciona a única chave do usuário, caso
ela esteja ativa. A interface atual não mantém sessões: cada pedido exige
novamente e-mail e senha. O material privado é decifrado só depois de validar
as credenciais, a posse da chave e a ausência de revogação. Esse módulo apenas
autoriza; signatures.signing realiza a assinatura do PDF.

Importar este pacote não consulta o banco nem libera chaves.
"""
