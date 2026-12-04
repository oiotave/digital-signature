from dataclasses import dataclass
from datetime import datetime

from psycopg import Connection


@dataclass(frozen=True)
class SignatureAttribution:
    """Identifica autor, chave pública e instante registrado pelo PostgreSQL.

    A classe contém apenas metadados. Ela não afirma que o PDF fornecido por
    alguém é íntegro; essa verificação criptográfica é feita em verification.py.
    """

    signature_id: int
    user_id: int
    user_name: str
    key_id: int
    public_key: str
    created_at: datetime


def get_signature_attribution(
    connection: Connection, *, signature_id: int
) -> SignatureAttribution | None:
    """Obtém o autor, a chave usada e a data/hora de uma assinatura.

    Args:
        connection: Conexão aberta com o banco da aplicação.
        signature_id: Identificador de signatures.id, gerado na assinatura.

    Returns:
        Metadados vinculados pelas chaves estrangeiras do esquema, ou None
        quando não existir assinatura com esse identificador.

    Raises:
        ValueError: Se o identificador não for um inteiro positivo.
        psycopg.Error: Se a consulta ao banco falhar.
    """
    if isinstance(signature_id, bool) or not isinstance(signature_id, int) or signature_id <= 0:
        raise ValueError("signature_id deve ser um inteiro positivo")

    # A FK composta (key_id, user_id) de signatures garante que a chave do
    # JOIN pertence ao mesmo usuário responsável pela assinatura. A coluna
    # created_at é TIMESTAMPTZ e guarda o instante registrado pelo servidor.
    row = connection.execute(
        """SELECT s.id, s.user_id, u.name, s.key_id, k.public_key, s.created_at
           FROM signatures AS s
           JOIN users AS u ON u.id = s.user_id
           JOIN user_keys AS k ON k.id = s.key_id AND k.user_id = s.user_id
           WHERE s.id = %s""",
        (signature_id,),
    ).fetchone()
    if row is None:
        return None

    return SignatureAttribution(*row)
