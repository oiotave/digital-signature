import argparse
from dataclasses import dataclass, field
from datetime import datetime
from getpass import getpass
from pathlib import Path
from typing import Mapping

import psycopg
from cryptography.exceptions import InvalidTag
from psycopg import Connection

from src.auth.authentication import (AuthenticationError, AuthorizationError, KeyMaterialError, authorize_signing)
from src.database.init_db import load_settings
from src.documents.stamp import append_signature_stamp
from src.documents.storage import get_user_document
from src.signatures.embedded import embed_pdf_signature

@dataclass(frozen=True)
class SignedDocument:
    """Resultado da assinatura, com ID do documento quando já persistido."""
    signature_id: int
    user_id: int
    key_id: int
    created_at: datetime
    document_hash: bytes = field(repr=False)
    signature: bytes = field(repr=False)
    pdf_data: bytes = field(repr=False)
    document_id: int | None = None

def sign_document(connection: Connection, *, email: str, password: str,
                  pdf_data: bytes, source_filename: str = "documento.pdf",
                  document_id: int | None = None) -> SignedDocument:
    """Assina e persiste o PDF na mesma transação do registro criptográfico.

    document_id indica uma submissão pendente bloqueada nesta transação.
    Sem ele, a operação cria uma linha nova em documents com original e final.
    """
    name = Path(source_filename).name.strip()
    if document_id is None and not name:
        raise ValueError("Informe o nome do documento")
    if document_id is not None and (
        isinstance(document_id, bool) or not isinstance(document_id, int) or document_id <= 0
    ):
        raise ValueError("document_id deve ser um inteiro positivo")
    
    # A autorização ocorre em cada chamada
    with connection.transaction():
        authorized = authorize_signing(connection, email=email, password=password)

        if document_id is not None:
            # A versão assinada deve vir dos bytes originais persistidos, não
            # de um PDF diferente fornecido pelo cliente para o mesmo ID.
            stored = connection.execute(
                """SELECT original_pdf FROM documents
                   WHERE id = %s AND user_id = %s AND signature_id IS NULL
                   FOR UPDATE""",
                (document_id, authorized.user_id),
            ).fetchone()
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

        # RF08 grava o usuário autenticado e identifica a chave pública pelo
        # key_id. RF09 usa clock_timestamp() do PostgreSQL para que a data/hora
        # registrada não dependa do relógio informado pelo cliente.
        signature_row = connection.execute(
            """INSERT INTO signatures (user_id, document_hash, signature, key_id, created_at)
               VALUES (%s, %s, %s, %s, clock_timestamp())
               RETURNING id, created_at""",
            (authorized.user_id, document_hash, signature, authorized.key_id)).fetchone()

        if document_id is None:
            # A assinatura nova já nasce com estado assinado; ambos os BYTEA
            # e o vínculo com signatures são confirmados juntos no commit.
            document_row = connection.execute(
                """INSERT INTO documents
                   (user_id, filename, original_pdf, signed_pdf, signature_id)
                   VALUES (%s, %s, %s, %s, %s) RETURNING id""",
                (authorized.user_id, name, pdf_data, embedded.pdf_data, signature_row[0]),
            ).fetchone()
            saved_document_id = document_row[0]
        else:
            # Uma submissão pendente deve pertencer ao autor autenticado e
            # continuar sem assinatura. O chamador segura FOR UPDATE nela.
            updated = connection.execute(
                """UPDATE documents SET signed_pdf = %s, signature_id = %s
                   WHERE id = %s AND user_id = %s AND signature_id IS NULL""",
                (embedded.pdf_data, signature_row[0], document_id, authorized.user_id),
            )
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

def load_source_pdf(input_path: Path, output_path: Path) -> bytes:
    """Lê o PDF de entrada sem permitir sobrescrever um arquivo existente"""
    
    if input_path.resolve() == output_path.resolve():
        raise ValueError("O PDF de saída deve ser diferente do PDF de entrada")
    
    if output_path.exists():
        raise FileExistsError("O arquivo de saída já existe")
    
    return input_path.read_bytes()

def sign_pdf_to_file(
    settings: Mapping[str, str | int], *, email: str, password: str,
    pdf_data: bytes, output_path: Path, source_filename: str = "documento.pdf",
) -> SignedDocument:
    """Assina um PDF novo e grava uma cópia local do final persistido."""

    output_created = False
    completed = False
    try:
        with psycopg.connect(
            host=settings["host"],
            port=settings["port"],
            user=settings["user"],
            password=settings["password"],
            dbname=settings["database"]) as connection:
            
            with connection.transaction():
                result = sign_document(
                    connection,
                    email=email,
                    password=password,
                    pdf_data=pdf_data,
                    source_filename=source_filename)
                
                with output_path.open("xb") as output_file:
                    output_created = True
                    output_file.write(result.pdf_data)
        
        completed = True
        return result
    
    finally:
        if output_created and not completed:
            output_path.unlink(missing_ok=True)


def sign_stored_pdf_to_file(
    settings: Mapping[str, str | int], *, email: str, password: str,
    document_id: int, output_path: Path,
) -> SignedDocument:
    """Assina uma submissão pendente e atualiza o documento armazenado.

    O bloqueio FOR UPDATE impede duas operações simultâneas na mesma linha.
    A transação cobre assinatura, atualização do banco e gravação do arquivo;
    em caso de falha o arquivo criado é removido e a transação é desfeita.
    """
    if output_path.exists():
        raise FileExistsError("O arquivo de saída já existe")
    output_created = False
    completed = False
    try:
        with psycopg.connect(
            host=settings["host"], port=settings["port"], user=settings["user"],
            password=settings["password"], dbname=settings["database"]
        ) as connection:
            with connection.transaction():
                document = get_user_document(
                    connection, email=email, password=password,
                    document_id=document_id, for_update=True,
                )
                if document is None:
                    raise ValueError("Documento não encontrado para este usuário")
                if document.signature_id is not None:
                    raise ValueError("O documento já foi assinado")

                result = sign_document(
                    connection, email=email, password=password,
                    pdf_data=document.original_pdf,
                    document_id=document_id)
                with output_path.open("xb") as output_file:
                    output_created = True
                    output_file.write(result.pdf_data)
        completed = True
        return result
    finally:
        if output_created and not completed:
            output_path.unlink(missing_ok=True)

def main() -> None:
    """Recebe um PDF pelo terminal e salva sua versão carimbada e assinada"""
    parser = argparse.ArgumentParser(description="Assina um PDF com RSA-PSS/SHA-256")
    parser.add_argument("--email", required=True, help="E-mail cadastrado")
    parser.add_argument("--input", required=True, type=Path, help="PDF de entrada")
    parser.add_argument("--output", required=True, type=Path, help="PDF de saída")
    args = parser.parse_args()

    # Verificar configurações e leitura do arquivo antes de pedir a senha
    try:
        settings = load_settings()
        source_pdf = load_source_pdf(args.input, args.output)
    
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Não foi possível preparar a solicitação: {exc}\n")
    
    password = getpass("Senha: ")

    try:
        result = sign_pdf_to_file(
            settings,
            email=args.email,
            password=password,
            pdf_data=source_pdf,
            output_path=args.output,
            source_filename=args.input.name)

    except AuthenticationError:
        parser.exit(1, "Credenciais inválidas.\n")
    
    except AuthorizationError:
        parser.exit(1, "Chave indisponível para assinatura.\n")
    
    except (KeyMaterialError, InvalidTag):
        parser.exit(1, "Não foi possível usar a chave privada.\n")
    
    except ValueError as exc:
        parser.exit(1, f"PDF não assinado: {exc}\n")
    
    except psycopg.Error:
        parser.exit(1, "Falha ao registrar a assinatura no PostgreSQL.\n")
    
    except OSError as exc:
        parser.exit(1, f"Falha ao gravar o PDF de saída: {exc}\n")
    
    print(f"PDF assinado em {args.output}; documento {result.document_id}, "
          f"assinatura {result.signature_id}.")

if __name__ == "__main__":
    main()
