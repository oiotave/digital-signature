from dataclasses import dataclass
from datetime import datetime

from psycopg import Connection


@dataclass(frozen=True)
class SignatureAttribution:
    """Identifica autor, chave pública e instante registrado pelo PostgreSQL"""
    signature_id: int
    user_id: int
    user_name: str
    key_id: int
    public_key: str
    created_at: datetime

def get_signature_attribution(connection: Connection, *, signature_id: int) -> SignatureAttribution | None:
    """Obtém o autor, a chave usada e a data/hora de uma assinatura"""
    
    if isinstance(signature_id, bool) or not isinstance(signature_id, int) or signature_id <= 0:
        raise ValueError("signature_id deve ser um inteiro positivo")

    row = connection.execute(
        """SELECT s.id, s.user_id, u.name, s.key_id, k.public_key, s.created_at
           FROM signatures AS s
           JOIN users AS u ON u.id = s.user_id
           JOIN user_keys AS k ON k.id = s.key_id AND k.user_id = s.user_id
           WHERE s.id = %s""", (signature_id,)).fetchone()
    
    if row is None:
        return None

    return SignatureAttribution(*row)
