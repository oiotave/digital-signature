import base64
import binascii
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from dotenv import dotenv_values
from psycopg import Connection

# Nome da variável de ambiente usada para injetar a chave mestra fora do banco
MASTER_KEY_ENV = "DIGITAL_SIGNATURE_MASTER_KEY"
# Alternativa local: arquivo de texto fora do banco e ignorado pelo Git
_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"
# Os quatro primeiros bytes identificam a versão do formato armazenado
_FORMAT = b"DSK1"
# AES-GCM usa um nonce novo por cifragem; a biblioteca recomenda 12 bytes
_NONCE_SIZE = 12
# A API AESGCM anexa uma tag de autenticação de 16 bytes ao texto cifrado
_TAG_SIZE = 16
# Prefixo de domínio: impede confundir estes dados com outros usos da mesma chave
_AAD_PREFIX = b"digital-signature/user-keys/v1\0"

def load_master_key() -> bytes:
    """Obtém e valida a chave mestra AES-256 do ambiente"""

    # Não há valor padrão para evitar gravar dados com uma chave acidental.
    # Uma variável explícita de implantação sempre prevalece sobre o arquivo
    encoded = os.environ.get(MASTER_KEY_ENV)
    
    if encoded is None and _ENV_FILE.exists():
        # .env contém o segredo em texto puro; somente o dono do arquivo deve
        # conseguir lê-lo. O teste só é aplicado quando o arquivo será usado
        if _ENV_FILE.stat().st_mode & 0o077:
            raise ValueError("Proteja o arquivo .env com chmod 600")

        encoded = dotenv_values(_ENV_FILE, interpolate=False).get(MASTER_KEY_ENV)
    
    if not encoded:
        raise ValueError(
            f"Defina {MASTER_KEY_ENV} no ambiente ou em .env antes de armazenar chaves privadas")
    
    try:
        # validate=True recusa caracteres que não pertencem à codificação Base64
        key = base64.b64decode(encoded, validate=True)
    
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{MASTER_KEY_ENV} deve estar em Base64 válido") from exc
    
    if len(key) != 32:
        raise ValueError(f"{MASTER_KEY_ENV} deve conter exatamente 32 bytes")
    
    return key

def _associated_data(user_id: int, public_key: str) -> bytes:
    """Vincula criptograficamente o envelope ao dono e à chave pública"""

    # user_keys.user_id é um BIGINT positivo no modelo da aplicação
    if not 0 < user_id < 2**63:
        raise ValueError("user_id deve ser um BIGINT positivo")
    
    if not public_key:
        raise ValueError("public_key não pode estar vazia")
    
    return _AAD_PREFIX + user_id.to_bytes(8, "big") + public_key.encode("utf-8")

def encrypt_private_key(private_key_pem: bytes, *, user_id: int, public_key: str, master_key: bytes) -> bytes:
    """Cifra uma chave privada usando AES-256-GCM"""

    if not private_key_pem:
        raise ValueError("private_key_pem não pode estar vazia")

    if len(master_key) != 32:
        raise ValueError("master_key deve ter exatamente 32 bytes")
    
    associated_data = _associated_data(user_id, public_key)
    nonce = os.urandom(_NONCE_SIZE) # Um nonce aleatório novo evita reutilizar o mesmo par (chave, nonce)

    # encrypt() devolve o ciphertext com a tag de autenticação anexada
    ciphertext_and_tag = AESGCM(master_key).encrypt(nonce, private_key_pem, associated_data)

    # Uma única coluna BYTEA guarda tudo que será necessário para decifrar
    return _FORMAT + nonce + ciphertext_and_tag

def decrypt_private_key(encrypted_private_key: bytes, *, user_id: int, public_key: str, master_key: bytes) -> bytes:
    """Decifra um envelope produzido por encrypt_private_key"""

    # O menor envelope possível contém cabeçalho, nonce, um byte e a tag
    minimum_size = len(_FORMAT) + _NONCE_SIZE + _TAG_SIZE + 1
    if len(encrypted_private_key) < minimum_size or not encrypted_private_key.startswith(_FORMAT):
        raise ValueError("Formato de chave privada criptografada inválido")
    
    if len(master_key) != 32:
        raise ValueError("master_key deve ter exatamente 32 bytes")
    
    associated_data = _associated_data(user_id, public_key)
    nonce_start = len(_FORMAT)
    nonce_end = nonce_start + _NONCE_SIZE
    
    # A biblioteca verifica a tag antes de devolver qualquer texto puro
    return AESGCM(master_key).decrypt(
        encrypted_private_key[nonce_start:nonce_end],
        encrypted_private_key[nonce_end:],
        associated_data)

def store_user_key(connection: Connection, *, user_id: int, public_key: str,
                   private_key_pem: bytes, master_key: bytes | None = None) -> int:
    """Valida, cifra e insere um par de chaves na tabela user_keys"""

    try:
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        parsed_public_key = serialization.load_pem_public_key(public_key.encode("utf-8"))
    
    except (TypeError, ValueError) as exc:
        raise ValueError("As chaves devem ser um par RSA válido em formato PEM") from exc
    
    if (not isinstance(private_key, rsa.RSAPrivateKey)
        or not isinstance(parsed_public_key, rsa.RSAPublicKey)
        or private_key.key_size != 3072
        or private_key.public_key().public_numbers() != parsed_public_key.public_numbers()):
        raise ValueError("As chaves devem formar um par RSA-3072 correspondente")

    # O cadastro pode passar a chave mestra validada antes da transação. Para
    # outros chamadores, mantém-se a leitura segura do ambiente como padrão
    if master_key is None:
        master_key = load_master_key()

    # Toda a cifragem ocorre antes de construir os parâmetros enviados ao banco
    encrypted = encrypt_private_key(
        private_key_pem,
        user_id=user_id,
        public_key=public_key,
        master_key=master_key)

    # Placeholders mantêm os valores fora do texto SQL; não há PEM privado aqui
    row = connection.execute(
        """INSERT INTO user_keys (user_id, public_key, encrypted_private_key)
           VALUES (%s, %s, %s) RETURNING id""",
        (user_id, public_key, encrypted)).fetchone()
    
    # RETURNING evita uma consulta separada para obter a identidade gerada
    return row[0]