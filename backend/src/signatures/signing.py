from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from psycopg import Connection

from src.auth.authentication import authorize_signing
from src.documents.stamp import append_signature_stamp
from src.signatures.embedded import embed_pdf_signature

@dataclass(frozen=True)
class SignedDocument:
    """Resultado da assinatura, com ID do documento quando já persistido"""
    signature_id: int
    user_id: int
    key_id: int
    created_at: datetime
    document_hash: bytes = field(repr=False)
    signature: bytes = field(repr=False)
    pdf_data: bytes = field(repr=False)
    document_id: int | None = None

def sign_document(
    connection: Connection, *, email: str, password: str, pdf_data: bytes,
    source_filename: str = "documento.pdf", document_id: int | None = None) -> SignedDocument:
    """Assina e persiste o PDF na mesma transação do registro criptográfico"""
    
    name = Path(source_filename).name.strip()
    if document_id is None and not name:
        raise ValueError("Informe o nome do documento")
    
    if document_id is not None and (isinstance(document_id, bool) or not isinstance(document_id, int) or document_id <= 0):
        raise ValueError("document_id deve ser um inteiro positivo")
    
    # A autorização ocorre em cada chamada
    with connection.transaction():
        authorized = authorize_signing(connection, email=email, password=password)
        if document_id is not None:
            stored = connection.execute(
                """SELECT original_pdf FROM documents
                   WHERE id = %s AND user_id = %s AND signature_id IS NULL
                   FOR UPDATE""", (document_id, authorized.user_id)).fetchone()
            
            if stored is None or bytes(stored[0]) != pdf_data:
                raise ValueError("Documento pendente não encontrado ou conteúdo divergente")

        name_row = connection.execute(
            "SELECT name FROM users WHERE id = %s FOR SHARE",
            (authorized.user_id,)).fetchone()
        
        if name_row is None:
            raise ValueError("Usuário autenticado não encontrado")

        # Acrescenta a página visual antes de assinar. Em seguida, o
        # pyHanko incorpora o CMS por atualização incremental do PDF carimbado
        stamped_pdf = append_signature_stamp(pdf_data, user_name=name_row[0])
        embedded = embed_pdf_signature(stamped_pdf, private_key=authorized.private_key, user_name=name_row[0])
        document_hash = embedded.document_hash
        signature = embedded.signature

        signature_row = connection.execute(
            """INSERT INTO signatures (user_id, document_hash, signature, key_id, created_at)
               VALUES (%s, %s, %s, %s, clock_timestamp())
               RETURNING id, created_at""", (authorized.user_id, document_hash, signature, authorized.key_id)).fetchone()

        if document_id is None:
            document_row = connection.execute(
                """INSERT INTO documents
                   (user_id, filename, original_pdf, signed_pdf, signature_id)
                   VALUES (%s, %s, %s, %s, %s) RETURNING id""",
                   (authorized.user_id, name, pdf_data, embedded.pdf_data, signature_row[0])).fetchone()
            
            saved_document_id = document_row[0]
        
        else:
            # Uma submissão pendente deve pertencer ao autor autenticado e
            # continuar sem assinatura. O chamador segura FOR UPDATE nela.
            updated = connection.execute(
                """UPDATE documents SET signed_pdf = %s, signature_id = %s
                   WHERE id = %s AND user_id = %s AND signature_id IS NULL""",
                   (embedded.pdf_data, signature_row[0], document_id, authorized.user_id))
            
            if updated.rowcount != 1:
                raise ValueError("Documento pendente não encontrado para este usuário")
            
            saved_document_id = document_id

    # O resultado não contém a chave privada nem a senha. pdf_data não deve
    # ser alterado depois deste ponto, pois isso quebraria a verificação
    return SignedDocument(
        signature_id=signature_row[0],
        user_id=authorized.user_id,
        key_id=authorized.key_id,
        created_at=signature_row[1],
        document_hash=document_hash,
        signature=signature,
        pdf_data=embedded.pdf_data,
        document_id=saved_document_id)
