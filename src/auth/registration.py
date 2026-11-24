"""Cadastro de usuário com criação automática do par RSA-3072 (RF01).

Este módulo implementa somente o cadastro. A senha é protegida com Argon2id,
e a chave privada gerada em memória é entregue ao armazenamento cifrado do
RF02. Autenticação, login e autorização de assinaturas pertencem ao RF07.

Também há um comando de terminal para executar o cadastro sem passar a senha
na linha de comando, onde ela poderia aparecer no histórico do shell.
"""

import argparse
from dataclasses import dataclass
from getpass import getpass

import psycopg
from argon2 import PasswordHasher
from argon2.low_level import Type
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from psycopg import Connection
from psycopg.errors import UniqueViolation

from src.database.init_db import load_settings
from src.keys.storage import load_master_key, store_user_key


# Parâmetros explícitos evitam uma mudança silenciosa se os padrões da
# biblioteca forem alterados. memory_cost é medido em KiB: 65536 = 64 MiB.
# O salt aleatório é gerado internamente a cada chamada de hash().
PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)


@dataclass(frozen=True)
class RegisteredUser:
    """Resultado público do cadastro, sem senha ou chave privada.

    Attributes:
        user_id: Identificador criado em users.
        key_id: Identificador do par criado em user_keys.
        public_key: Chave pública PEM que pode ser distribuída para verificação.
    """

    user_id: int
    key_id: int
    public_key: str


def _validate_registration(name: str, email: str, password: str) -> tuple[str, str]:
    """Valida entradas mínimas e normaliza os campos públicos do cadastro.

    A verificação de e-mail é sintática e básica: este RF não envia mensagem
    de confirmação nem comprova a titularidade do endereço.

    Returns:
        Nome sem espaços nas extremidades e e-mail em minúsculas.

    Raises:
        ValueError: Se algum campo necessário estiver vazio ou o e-mail não
            tiver uma parte local e um domínio separados por @.
    """
    # Evita usuários cujo nome seja formado apenas por espaços.
    normalized_name = name.strip()
    if not normalized_name:
        raise ValueError("Informe um nome")

    # Normalização antes do INSERT evita duplicatas que diferem só por caixa.
    normalized_email = email.strip().lower()
    local_part, separator, domain = normalized_email.partition("@")
    if (
        not separator
        or not local_part
        or not domain
        or "@" in domain
        or any(character.isspace() for character in normalized_email)
    ):
        raise ValueError("Informe um e-mail válido")

    # A política de força de senha não faz parte do RF01; o campo deve existir.
    if not password or not password.strip():
        raise ValueError("Informe uma senha")
    return normalized_name, normalized_email


def register_user(
    connection: Connection, *, name: str, email: str, password: str
) -> RegisteredUser:
    """Cria usuário e par RSA-3072 de forma atômica no PostgreSQL.

    Args:
        connection: Conexão aberta com o banco da aplicação.
        name: Nome exibido do novo usuário.
        email: E-mail usado como identificador único.
        password: Senha em texto puro recebida somente nesta chamada.

    Returns:
        IDs criados e chave pública PEM, sem material secreto.

    Raises:
        ValueError: Para dados inválidos ou chave mestra ausente/inválida.
        UniqueViolation: Quando o e-mail já está cadastrado.
        psycopg.Error: Para outras falhas do PostgreSQL.

    O bloco transaction() confirma os dois INSERTs juntos ou os desfaz se
    qualquer etapa falhar. Se o chamador já iniciou uma transação maior, o
    Psycopg usa um savepoint; o commit externo ainda cabe ao chamador.
    """
    # Rejeitar entradas inválidas antes de gastar CPU com Argon2id e RSA.
    normalized_name, normalized_email = _validate_registration(name, email, password)
    # Carregar o segredo antes do primeiro INSERT evita começar um cadastro
    # que não poderia proteger a chave privada produzida em seguida.
    master_key = load_master_key()
    # Argon2id gera um salt novo; apenas o hash codificado vai para o banco.
    password_hash = PASSWORD_HASHER.hash(password)

    # A operação de cadastro só é válida se users e user_keys forem gravados.
    with connection.transaction():
        # O banco gera a identidade usada para vincular o envelope AES-GCM.
        user_row = connection.execute(
            """INSERT INTO users (name, email, password_hash)
               VALUES (%s, %s, %s) RETURNING id""",
            (normalized_name, normalized_email, password_hash),
        ).fetchone()
        user_id = user_row[0]

        # A biblioteca gera o par RSA; não há implementação própria da
        # primitiva criptográfica. 3072 bits atendem ao RNF04.
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        # O PEM privado existe somente em memória até ser cifrado pelo RF02.
        private_key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        # A chave pública não é secreta e fica legível para futura verificação.
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")

        # RF02 valida o par novamente e envia somente o envelope cifrado ao SQL.
        key_id = store_user_key(
            connection,
            user_id=user_id,
            public_key=public_key,
            private_key_pem=private_key_pem,
            master_key=master_key,
        )

    # O retorno não inclui a senha nem o PEM privado, evitando divulgação.
    return RegisteredUser(user_id=user_id, key_id=key_id, public_key=public_key)


def main() -> None:
    """Permite cadastrar uma pessoa pelo terminal, sem expor a senha em argv."""
    parser = argparse.ArgumentParser(description="Cadastra usuário e par RSA-3072")
    parser.add_argument("--name", required=True, help="Nome do usuário")
    parser.add_argument("--email", required=True, help="E-mail do usuário")
    args = parser.parse_args()

    # Erros de configuração aparecem antes de solicitar a senha ao operador.
    try:
        settings = load_settings()
        load_master_key()
    except ValueError as exc:
        parser.exit(1, f"Configuração inválida: {exc}\n")

    # getpass evita ecoar a senha e a confirmação detecta erros de digitação.
    password = getpass("Senha: ")
    confirmation = getpass("Confirme a senha: ")
    if password != confirmation:
        parser.exit(1, "As senhas não coincidem.\n")

    try:
        # A conexão aponta diretamente para o banco da aplicação.
        with psycopg.connect(
            host=settings["host"],
            port=settings["port"],
            user=settings["user"],
            password=settings["password"],
            dbname=settings["database"],
        ) as connection:
            registered = register_user(
                connection, name=args.name, email=args.email, password=password
            )
    except UniqueViolation:
        parser.exit(1, "E-mail já cadastrado.\n")
    except ValueError as exc:
        parser.exit(1, f"Cadastro inválido: {exc}\n")
    except psycopg.Error:
        # Não imprimir detalhes da conexão evita divulgar credenciais em logs.
        parser.exit(1, "Falha ao cadastrar no PostgreSQL.\n")

    # Exibir apenas identificadores públicos confirma o sucesso da operação.
    print(f"Usuário {registered.user_id} cadastrado com chave {registered.key_id}.")


# A importação do módulo não executa cadastro nem solicita senha.
if __name__ == "__main__":
    main()
