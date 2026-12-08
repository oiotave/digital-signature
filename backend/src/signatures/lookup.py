from dataclasses import dataclass
from io import BytesIO

from psycopg import Connection
from pyhanko.pdf_utils.reader import PdfFileReader

@dataclass(frozen=True)
class SignatureLookup:
    """ID encontrado ou motivo pelo qual não há vínculo seguro com o banco"""
    signature_id: int | None
    reason: str | None = None

def identify_signature_record(connection: Connection, *, pdf_data: bytes) -> SignatureLookup:
    """Busca o registro pelos bytes RSA-PSS contidos no CMS do PDF"""
    
    if not pdf_data:
        return SignatureLookup(None, "PDF vazio ou ausente")

    try:
        reader = PdfFileReader(BytesIO(pdf_data), strict=True)
        if not reader.embedded_signatures:
            return SignatureLookup(None, "PDF sem assinatura incorporada")
        
        if len(reader.embedded_signatures) != 1 or len(reader.embedded_regular_signatures) != 1:
            return SignatureLookup(None, "O PDF deve conter exatamente uma assinatura incorporada")
        
        signer_infos = reader.embedded_regular_signatures[0].signed_data["signer_infos"]
        if len(signer_infos) != 1:
            return SignatureLookup(None, "O CMS deve conter exatamente um signatário")
        
        signature = signer_infos[0]["signature"].native
        # O projeto produz exclusivamente RSA-3072, cuja assinatura ocupa
        # 384 bytes. Um campo de outro tamanho não pode identificar um
        # registro criado por esta aplicação.
        if not isinstance(signature, bytes) or len(signature) != 384:
            return SignatureLookup(None, "Assinatura incorporada não corresponde a RSA-3072")
    
    except Exception:
        return SignatureLookup(None, "PDF ou assinatura incorporada inválidos")

    rows = connection.execute(
        "SELECT id FROM signatures WHERE signature = %s LIMIT 2", (signature,)).fetchall()
    
    if not rows:
        return SignatureLookup(None, "Assinatura incorporada não encontrada no banco")
    
    if len(rows) > 1:
        return SignatureLookup(None, "Assinatura corresponde a mais de um registro")
    
    return SignatureLookup(rows[0][0])
