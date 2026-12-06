from dataclasses import dataclass
from datetime import datetime
from io import BytesIO
from pathlib import Path

from psycopg import Connection
from pypdf import PdfReader
from pypdf.errors import PdfReadError

from src.auth.authentication import authenticate_user
from src.signatures.verification import VerificationResult, verify_document


@dataclass(frozen=True)
class DocumentSummary:
    """Linha de consulta do RF05, com estado derivado dos dados persistidos."""

    document_id: int
    filename: str
    submitted_at: datetime
    signature_id: int | None
    signed_at: datetime | None

    @property
    def status(self) -> str:
        """Distingue uma submissão pendente de uma assinatura concluída."""
        return "assinado" if self.signature_id is not None else "pendente"


@dataclass(frozen=True)
class StoredDocument:
    """Conteúdo armazenado, disponível apenas ao usuário autenticado."""

    document_id: int
    user_id: int
    filename: str
    original_pdf: bytes
    signed_pdf: bytes | None
    signature_id: int | None
    submitted_at: datetime


def _validate_pdf(pdf_data: bytes) -> None:
    """Recusa submissões vazias, inválidas ou protegidas por senha."""
    if not pdf_data:
        raise ValueError("Informe um PDF para submissão")
    try:
        reader = PdfReader(BytesIO(pdf_data), strict=True)
        if reader.is_encrypted or not reader.pages:
            raise ValueError("O PDF deve ter páginas e não pode estar criptografado")
        if any(field.get("/FT") == "/Sig" for field in (reader.get_fields() or {}).values()):
            raise ValueError("Submeta um PDF sem assinatura incorporada")
    except PdfReadError as exc:
        raise ValueError("PDF inválido ou corrompido") from exc


def submit_document(
    connection: Connection, *, email: str, password: str,
    filename: str, pdf_data: bytes,
) -> DocumentSummary:
    """Autentica o dono e guarda um PDF original com estado pendente.

    O conteúdo é armazenado em BYTEA no PostgreSQL. A consulta posterior não
    depende de um caminho de arquivo local que poderia desaparecer ou mudar.
    """
    user = authenticate_user(connection, email=email, password=password)
    return submit_document_for_user(
        connection, user_id=user.user_id, filename=filename, pdf_data=pdf_data,
    )


def submit_document_for_user(
    connection: Connection, *, user_id: int, filename: str, pdf_data: bytes,
) -> DocumentSummary:
    """Guarda uma submissão do dono já autenticado pela sessão HTTP."""
    name = Path(filename).name.strip()
    if not name or name in (".", ".."):
        raise ValueError("Informe um nome de arquivo válido")
    _validate_pdf(pdf_data)
    with connection.transaction():
        row = connection.execute(
            """INSERT INTO documents (user_id, filename, original_pdf)
               VALUES (%s, %s, %s) RETURNING id, submitted_at""",
            (user_id, name, pdf_data),
        ).fetchone()
    return DocumentSummary(row[0], name, row[1], None, None)


def list_user_documents(
    connection: Connection, *, email: str, password: str,
) -> list[DocumentSummary]:
    """Lista somente as submissões do usuário autenticado, com seu estado."""
    user = authenticate_user(connection, email=email, password=password)
    return list_documents_for_user(connection, user_id=user.user_id)


def list_documents_for_user(connection: Connection, *, user_id: int) -> list[DocumentSummary]:
    """Consulta documentos do usuário identificado pela sessão HTTP."""
    rows = connection.execute(
        """SELECT d.id, d.filename, d.submitted_at, d.signature_id, s.created_at
           FROM documents AS d
           LEFT JOIN signatures AS s ON s.id = d.signature_id
           WHERE d.user_id = %s ORDER BY d.submitted_at DESC, d.id DESC""",
        (user_id,),
    ).fetchall()
    return [DocumentSummary(*row) for row in rows]


def get_user_document(
    connection: Connection, *, email: str, password: str,
    document_id: int, for_update: bool = False,
) -> StoredDocument | None:
    """Recupera original e versão assinada somente para o proprietário.

    for_update deve ser usado dentro de uma transação ao assinar um documento
    pendente: o bloqueio evita duas assinaturas concorrentes da mesma linha.
    """
    if isinstance(document_id, bool) or not isinstance(document_id, int) or document_id <= 0:
        raise ValueError("document_id deve ser um inteiro positivo")
    user = authenticate_user(connection, email=email, password=password)
    return get_document_for_user(
        connection, user_id=user.user_id, document_id=document_id, for_update=for_update,
    )


def get_document_for_user(
    connection: Connection, *, user_id: int, document_id: int, for_update: bool = False,
) -> StoredDocument | None:
    """Recupera um PDF após a camada HTTP já ter autenticado a sessão."""
    if isinstance(document_id, bool) or not isinstance(document_id, int) or document_id <= 0:
        raise ValueError("document_id deve ser um inteiro positivo")
    lock = " FOR UPDATE" if for_update else ""
    row = connection.execute(
        """SELECT id, user_id, filename, original_pdf, signed_pdf,
                  signature_id, submitted_at
           FROM documents WHERE id = %s AND user_id = %s""" + lock,
        (document_id, user_id),
    ).fetchone()
    if row is None:
        return None
    # Psycopg pode retornar memoryview para BYTEA dependendo do cursor.
    return StoredDocument(row[0], row[1], row[2], bytes(row[3]),
                          bytes(row[4]) if row[4] is not None else None, row[5], row[6])


def verify_stored_document(
    connection: Connection, *, email: str, password: str, document_id: int,
) -> VerificationResult:
    """RF06: verifica a assinatura ligada ao PDF guardado no banco.

    A busca exige autenticação e filtra user_id antes de ler o BYTEA. O RF04
    compara o PDF recuperado com a assinatura e a chave pública registradas;
    nenhum caminho fornecido pelo cliente substitui o documento armazenado.
    """
    document = get_user_document(
        connection, email=email, password=password, document_id=document_id,
    )
    if document is None:
        raise ValueError("Documento não encontrado para este usuário")
    if document.signature_id is None or document.signed_pdf is None:
        raise ValueError("O documento ainda não possui assinatura")
    return verify_document(
        connection, pdf_data=document.signed_pdf, signature_id=document.signature_id,
    )
