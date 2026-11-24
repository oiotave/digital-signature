"""Autenticação e autorização de uma solicitação de assinatura (RF07).

O projeto usa atualmente comandos de terminal, sem sessão persistente. Por
isso, cada chamada a authorize_signing exige e-mail e senha novamente. O
material privado só é decifrado depois de verificar a senha Argon2id e de
confirmar que a chave pertence ao usuário e não foi revogada.

Este módulo não produz uma assinatura: a futura implementação do RF03 deverá
chamar authorize_signing para cada solicitação antes de usar a chave retornada.
"""

import argparse
from dataclasses import dataclass, field
from getpass import getpass

import psycopg
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from psycopg import Connection

from src.auth.registration import PASSWORD_HASHER
from src.database.init_db import load_settings
from src.keys.storage import decrypt_private_key, load_master_key


# Um hash fictício impõe o mesmo trabalho Argon2id quando o e-mail não existe.
# A senha usada aqui não concede acesso: mesmo que o hash seja verificado, a
# ausência da linha em users sempre leva ao erro genérico de autenticação.
_DUMMY_PASSWORD_HASH = PASSWORD_HASHER.hash("usuario-inexistente")


class AuthenticationError(Exception):
    """Falha genérica de credenciais, sem revelar se o e-mail existe."""


class AuthorizationError(Exception):
    """Usuário autenticado não possui a chave ativa solicitada."""


class KeyMaterialError(Exception):
    """Chave armazenada não pôde ser validada para assinatura."""


@dataclass(frozen=True)
class AuthenticatedUser:
    """Identidade comprovada pela senha, sem guardar a própria senha.

    Attributes:
        user_id: Identificador obtido diretamente da tabela users.
        email: E-mail normalizado registrado no banco.
    """

    user_id: int
    email: str


@dataclass(frozen=True)
class AuthorizedSigningKey:
    """Chave liberada em memória após uma solicitação autenticada.

    O campo private_key é omitido da representação textual da instância para
    reduzir o risco de divulgação acidental em logs e mensagens de depuração.
    A classe não é um token de sessão nem impede reutilização por si só. O RF03
    deverá chamar authorize_signing em cada solicitação, sem aceitar uma
    instância fornecida externamente. Este objeto não deve ir ao cliente.
    """

    user_id: int
    key_id: int
    public_key: str
    private_key: rsa.RSAPrivateKey = field(repr=False)


def authenticate_user(
    connection: Connection, *, email: str, password: str
) -> AuthenticatedUser:
    """Verifica a senha Argon2id cadastrada para um e-mail.

    Args:
        connection: Conexão aberta com o banco da aplicação.
        email: E-mail informado pelo solicitante; será normalizado como no RF01.
        password: Senha recebida em memória para esta tentativa.

    Returns:
        Identidade obtida do banco após a verificação da senha.

    Raises:
        AuthenticationError: Para usuário ausente, senha incorreta ou hash
            armazenado inválido. A mensagem é idêntica nesses casos.
        psycopg.Error: Para falhas de consulta ao banco.
    """
    # A mesma normalização do cadastro permite localizar e-mails com caixa
    # diferente sem alterar a identidade armazenada.
    normalized_email = email.strip().lower()
    row = connection.execute(
        "SELECT id, email, password_hash FROM users WHERE email = %s",
        (normalized_email,),
    ).fetchone()

    # A ausência de usuário também executa Argon2id. Isso aproxima o tempo de
    # resposta dos casos "e-mail inexistente" e "senha incorreta".
    password_hash = row[2] if row is not None else _DUMMY_PASSWORD_HASH
    try:
        PASSWORD_HASHER.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        raise AuthenticationError("Credenciais inválidas") from None

    # Mesmo que alguém adivinhe a senha do hash fictício, a conta não existe.
    if row is None:
        raise AuthenticationError("Credenciais inválidas")

    # O ID usado em autorizações seguintes vem do banco, nunca do solicitante.
    return AuthenticatedUser(user_id=row[0], email=row[1])


def authorize_signing(
    connection: Connection,
    *,
    email: str,
    password: str,
    key_id: int | None = None,
) -> AuthorizedSigningKey:
    """Autentica o usuário e libera apenas uma chave ativa de sua propriedade.

    Args:
        connection: Conexão aberta com o banco da aplicação.
        email: E-mail do solicitante.
        password: Senha exigida a cada pedido de assinatura.
        key_id: ID opcional da chave desejada. Sem ele, usa-se a chave ativa
            mais recente do usuário, ordenada por data e ID.

    Returns:
        Identificadores e objeto RSA privado em memória, para uso imediato
        pela futura operação de assinatura. O retorno não deve ir ao cliente.

    Raises:
        AuthenticationError: Se as credenciais não forem válidas.
        AuthorizationError: Se não houver chave ativa pertencente ao usuário.
        KeyMaterialError: Se os dados da chave armazenada forem inconsistentes.
        ValueError ou InvalidTag: Se a chave mestra estiver inválida ou se o
            envelope AES-GCM não passar na autenticação.
    """
    # A consulta à chave privada não ocorre antes de validar a senha.
    user = authenticate_user(connection, email=email, password=password)

    if key_id is None:
        # Seleciona uma chave não revogada do usuário autenticado. O desempate
        # pelo ID torna a escolha estável se duas datas forem iguais.
        row = connection.execute(
            """SELECT id, public_key, encrypted_private_key
               FROM user_keys
               WHERE user_id = %s AND revoked_at IS NULL
               ORDER BY created_at DESC, id DESC
               LIMIT 1""",
            (user.user_id,),
        ).fetchone()
    else:
        # Mesmo com um key_id informado, o SQL exige o mesmo user_id e recusa
        # chaves revogadas. Um ID de outro usuário não concede acesso.
        row = connection.execute(
            """SELECT id, public_key, encrypted_private_key
               FROM user_keys
               WHERE user_id = %s AND id = %s AND revoked_at IS NULL""",
            (user.user_id, key_id),
        ).fetchone()

    if row is None:
        raise AuthorizationError("Chave indisponível para assinatura")

    selected_key_id, public_key, encrypted_private_key = row
    # A chave mestra continua fora do banco; só é lida após autenticação e
    # seleção de uma chave ativa pertencente ao usuário.
    private_key_pem = decrypt_private_key(
        encrypted_private_key,
        user_id=user.user_id,
        public_key=public_key,
        master_key=load_master_key(),
    )

    # A tag de GCM protege o conteúdo, mas validar novamente o PEM garante
    # que a futura assinatura receberá um par RSA-3072 consistente.
    try:
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        parsed_public_key = serialization.load_pem_public_key(public_key.encode("utf-8"))
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise KeyMaterialError("Par de chaves armazenado inválido") from exc
    if (
        not isinstance(private_key, rsa.RSAPrivateKey)
        or not isinstance(parsed_public_key, rsa.RSAPublicKey)
        or private_key.key_size != 3072
        or private_key.public_key().public_numbers() != parsed_public_key.public_numbers()
    ):
        raise KeyMaterialError("Par de chaves armazenado inválido")

    return AuthorizedSigningKey(
        user_id=user.user_id,
        key_id=selected_key_id,
        public_key=public_key,
        private_key=private_key,
    )


def main() -> None:
    """Exercita a autorização por terminal; ainda não assina documentos."""
    parser = argparse.ArgumentParser(description="Confere acesso a uma chave de assinatura")
    parser.add_argument("--email", required=True, help="E-mail cadastrado")
    parser.add_argument("--key-id", type=int, help="ID da chave desejada (opcional)")
    args = parser.parse_args()

    # Verifica a configuração de conexão antes de pedir a senha no terminal.
    try:
        settings = load_settings()
    except ValueError as exc:
        parser.exit(1, f"Configuração inválida: {exc}\n")
    password = getpass("Senha: ")

    try:
        with psycopg.connect(
            host=settings["host"],
            port=settings["port"],
            user=settings["user"],
            password=settings["password"],
            dbname=settings["database"],
        ) as connection:
            authorized = authorize_signing(
                connection, email=args.email, password=password, key_id=args.key_id
            )
    except AuthenticationError:
        parser.exit(1, "Credenciais inválidas.\n")
    except AuthorizationError:
        parser.exit(1, "Chave indisponível para assinatura.\n")
    except (KeyMaterialError, ValueError, InvalidTag):
        # Não enviar detalhes do segredo AES-GCM nem da chave privada à saída.
        parser.exit(1, "Não foi possível liberar a chave de assinatura.\n")
    except psycopg.Error:
        parser.exit(1, "Falha ao consultar o PostgreSQL.\n")

    # O comando informa apenas IDs públicos; o objeto privado é descartado ao
    # terminar o processo e nenhuma assinatura foi produzida.
    print(f"Autorizado: usuário {authorized.user_id}, chave {authorized.key_id}.")


# A importação do módulo não solicita senha nem acessa o banco.
if __name__ == "__main__":
    main()