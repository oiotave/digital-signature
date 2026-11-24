"""
Proteção e persistência das chaves privadas (RF02)

storage.py recebe o par gerado por auth.registration e cifra a chave privada
antes de gravá-la no PostgreSQL. A chave mestra AES-256 vem do ambiente ou do
arquivo .env, separada do banco. A coluna encrypted_private_key recebe um
envelope binário versionado; o PEM privado em texto puro nunca é enviado ao
SQL. A geração automática do par RSA-3072 pertence ao cadastro.

Importar este pacote não lê a chave mestra nem acessa o banco.
"""