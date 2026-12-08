from dataclasses import dataclass, field

from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from psycopg import Connection

from src.auth.registration import PASSWORD_HASHER
from src.keys.storage import decrypt_private_key, load_master_key

# Um hash fictício para quando o e-mail não existe
_DUMMY_PASSWORD_HASH = PASSWORD_HASHER.hash("usuario-inexistente")

class AuthenticationError(Exception):
    """Falha genérica de credenciais, sem revelar se o e-mail existe"""

class AuthorizationError(Exception):
    """Usuário autenticado não possui a chave ativa solicitada"""

class KeyMaterialError(Exception):
    """Chave armazenada não pôde ser validada para assinatura"""

@dataclass(frozen=True)
class AuthenticatedUser:
    """Identidade comprovada pela senha, sem guardar a própria senha"""
    user_id: int
    email: str

@dataclass(frozen=True)
class AuthorizedSigningKey:
    """Chave liberada em memória após uma solicitação autenticada"""
    user_id: int
    key_id: int
    public_key: str
    private_key: rsa.RSAPrivateKey = field(repr=False)

def authenticate_user(connection: Connection, *, email: str, password: str) -> AuthenticatedUser:
    """Verifica a senha Argon2id cadastrada para um e-mail"""
    
    normalized_email = email.strip().lower()
    row = connection.execute(
        "SELECT id, email, password_hash FROM users WHERE email = %s", (normalized_email,)).fetchone()

    password_hash = row[2] if row is not None else _DUMMY_PASSWORD_HASH
    
    try:
        PASSWORD_HASHER.verify(password_hash, password)
    
    except (VerificationError, InvalidHashError):
        raise AuthenticationError("Credenciais inválidas") from None

    if row is None: # Mesmo que alguém adivinhe a senha do hash fictício, a conta não existe
        raise AuthenticationError("Credenciais inválidas")

    # O ID usado em autorizações seguintes vem do banco, nunca do solicitante
    return AuthenticatedUser(user_id=row[0], email=row[1])

def authorize_signing(connection: Connection, *, email: str, password: str) -> AuthorizedSigningKey:
    """Autentica o usuário e libera sua única chave, se estiver ativa."""

    # A consulta à chave privada não ocorre antes de validar a senha
    user = authenticate_user(connection, email=email, password=password)

    # O índice único de user_keys garante no máximo um registro por usuário.
    # A consulta não recebe ID de chave do cliente e recusa chaves revogadas.
    row = connection.execute(
        """SELECT id, public_key, encrypted_private_key
           FROM user_keys
           WHERE user_id = %s AND revoked_at IS NULL
           FOR SHARE""", (user.user_id,)).fetchone()

    if row is None:
        raise AuthorizationError("Chave indisponível para assinatura")

    selected_key_id, public_key, encrypted_private_key = row
    
    # A chave mestra continua fora do banco; só é lida após autenticação e
    # seleção de uma chave ativa pertencente ao usuário
    private_key_pem = decrypt_private_key(
        encrypted_private_key,
        user_id=user.user_id,
        public_key=public_key,
        master_key=load_master_key())

    # A tag de GCM protege o conteúdo, mas validar novamente o PEM garante
    # que a futura assinatura receberá um par RSA-3072 consistente
    try:
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        parsed_public_key = serialization.load_pem_public_key(public_key.encode("utf-8"))
    
    except (TypeError, ValueError, UnsupportedAlgorithm) as exc:
        raise KeyMaterialError("Par de chaves armazenado inválido") from exc
    
    if (not isinstance(private_key, rsa.RSAPrivateKey)
        or not isinstance(parsed_public_key, rsa.RSAPublicKey)
        or private_key.key_size != 3072
        or private_key.public_key().public_numbers() != parsed_public_key.public_numbers()):
        raise KeyMaterialError("Par de chaves armazenado inválido")

    return AuthorizedSigningKey(
        user_id=user.user_id,
        key_id=selected_key_id,
        public_key=public_key,
        private_key=private_key)