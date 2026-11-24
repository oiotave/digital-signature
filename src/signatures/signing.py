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
from src.signatures.embedded import embed_pdf_signature

@dataclass(frozen=True)
class SignedDocument:
    """Resultado de uma operação de assinatura, sem material privado"""
    signature_id: int
    user_id: int
    key_id: int
    created_at: datetime
    document_hash: bytes = field(repr=False)
    signature: bytes = field(repr=False)
    pdf_data: bytes = field(repr=False)

def sign_document(connection: Connection, *, email: str, password: str,
                  pdf_data: bytes, key_id: int | None = None,) -> SignedDocument:
    """Produz um PDF carimbado, assinado internamente, e registra a operação"""
    
    # A autorização ocorre em cada chamada
    with connection.transaction():
        authorized = authorize_signing(connection, email=email, password=password, key_id=key_id)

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

        # Cada chamada bem-sucedida faz um único INSERT
        signature_row = connection.execute(
            """INSERT INTO signatures (user_id, document_hash, signature, key_id, created_at)
               VALUES (%s, %s, %s, %s, clock_timestamp())
               RETURNING id, created_at""",
            (authorized.user_id, document_hash, signature, authorized.key_id)).fetchone()

    # O resultado não contém a chave privada nem a senha. pdf_data não deve
    # ser alterado depois deste ponto, pois isso quebraria a verificação
    return SignedDocument(
        signature_id=signature_row[0],
        user_id=authorized.user_id,
        key_id=authorized.key_id,
        created_at=signature_row[1],
        document_hash=document_hash,
        signature=signature,
        pdf_data=embedded.pdf_data)

def load_source_pdf(input_path: Path, output_path: Path) -> bytes:
    """Lê o PDF de entrada sem permitir sobrescrever um arquivo existente"""
    
    if input_path.resolve() == output_path.resolve():
        raise ValueError("O PDF de saída deve ser diferente do PDF de entrada")
    
    if output_path.exists():
        raise FileExistsError("O arquivo de saída já existe")
    
    return input_path.read_bytes()

def sign_pdf_to_file(
    settings: Mapping[str, str | int], *, email: str, password: str,
    pdf_data: bytes, output_path: Path, key_id: int | None = None) -> SignedDocument:
    """Assina e grava o PDF com a mesma transação usada pelo comando direto."""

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
                    key_id=key_id)
                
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
    parser.add_argument("--key-id", type=int, help="Chave ativa específica (opcional)")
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
            key_id=args.key_id)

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
    
    print(f"PDF assinado em {args.output}; assinatura {result.signature_id}.")

if __name__ == "__main__":
    main()
