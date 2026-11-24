"""Autentica o usuário e incorpora uma assinatura CMS ao PDF (RF03/RF10).

O PostgreSQL guarda uma cópia da assinatura e o hash do /ByteRange para
consulta futura. A assinatura verificável também está dentro do próprio PDF.
"""

import argparse
from dataclasses import dataclass, field
from datetime import datetime
from getpass import getpass
from pathlib import Path

import psycopg
from cryptography.exceptions import InvalidTag
from psycopg import Connection

from src.auth.authentication import (
    AuthenticationError,
    AuthorizationError,
    KeyMaterialError,
    authorize_signing,
)
from src.database.init_db import load_settings
from src.documents.stamp import append_signature_stamp
from src.signatures.embedded import embed_pdf_signature


@dataclass(frozen=True)
class SignedDocument:
    """Resultado de uma operação de assinatura, sem material privado.

    Attributes:
        signature_id: Identificador da linha gravada em signatures.
        user_id: Autor autenticado da operação.
        key_id: Par de chaves utilizado.
        created_at: Horário da assinatura registrado pelo PostgreSQL.
        document_hash: SHA-256 dos trechos cobertos pelo /ByteRange do PDF.
        signature: Bytes RSA-PSS extraídos do CMS incorporado e copiados ao banco.
        pdf_data: PDF final que deve ser entregue sem qualquer edição posterior.
    """

    signature_id: int
    user_id: int
    key_id: int
    created_at: datetime
    document_hash: bytes = field(repr=False)
    signature: bytes = field(repr=False)
    pdf_data: bytes = field(repr=False)


def sign_document(
    connection: Connection,
    *,
    email: str,
    password: str,
    pdf_data: bytes,
    key_id: int | None = None,
) -> SignedDocument:
    """Produz um PDF carimbado, assinado internamente, e registra a operação.

    Args:
        connection: Conexão Psycopg com o banco da aplicação.
        email: E-mail do usuário que solicita a assinatura.
        password: Senha exigida para esta solicitação específica.
        pdf_data: Bytes do PDF original submetido pelo usuário.
        key_id: Chave opcional. Sem ela, usa a chave ativa mais recente.

    Returns:
        PDF final, hash, assinatura e metadados da linha inserida.

    Raises:
        AuthenticationError: Se o e-mail ou a senha não forem válidos.
        AuthorizationError: Se não houver chave ativa do usuário.
        ValueError: Para PDF ou nome incompatível com o carimbo.
        psycopg.Error: Se uma consulta ou inserção falhar no banco.

    O contexto transaction() mantém a chave selecionada sob bloqueio de
    leitura até a inserção da assinatura. Em uma transação externa, Psycopg
    cria um savepoint; o commit externo continua a cargo do chamador.
    """
    # A autorização ocorre em cada chamada; nenhum ID ou objeto de chave
    # fornecido pelo cliente substitui a verificação da senha Argon2id.
    with connection.transaction():
        authorized = authorize_signing(
            connection, email=email, password=password, key_id=key_id
        )

        # O nome do carimbo é lido do banco pelo ID autenticado. FOR SHARE
        # mantém esse valor estável enquanto o PDF e a assinatura são criados.
        name_row = connection.execute(
            "SELECT name FROM users WHERE id = %s FOR SHARE",
            (authorized.user_id,),
        ).fetchone()
        if name_row is None:
            raise ValueError("Usuário autenticado não encontrado")

        # RF10 acrescenta a página visual antes de assinar. Em seguida, o
        # pyHanko incorpora o CMS por atualização incremental do PDF carimbado.
        stamped_pdf = append_signature_stamp(pdf_data, user_name=name_row[0])
        embedded = embed_pdf_signature(
            stamped_pdf,
            private_key=authorized.private_key,
            user_name=name_row[0],
        )

        # /Contents ocupa espaço no próprio PDF e não pode ser incluído no
        # digest que ele assina. O hash salvo é o do /ByteRange, incluindo o
        # carimbo, e os bytes RSA são os mesmos do CMS incorporado.
        document_hash = embedded.document_hash
        signature = embedded.signature

        # Cada chamada bem-sucedida faz um único INSERT. clock_timestamp()
        # registra o horário próximo da assinatura, em vez do início da
        # transação que também incluiu autenticação e processamento do PDF.
        signature_row = connection.execute(
            """INSERT INTO signatures
                   (user_id, document_hash, signature, key_id, created_at)
               VALUES (%s, %s, %s, %s, clock_timestamp())
               RETURNING id, created_at""",
            (authorized.user_id, document_hash, signature, authorized.key_id),
        ).fetchone()

    # O resultado não contém a chave privada nem a senha. pdf_data não deve
    # ser alterado depois deste ponto, pois isso quebraria a verificação.
    return SignedDocument(
        signature_id=signature_row[0],
        user_id=authorized.user_id,
        key_id=authorized.key_id,
        created_at=signature_row[1],
        document_hash=document_hash,
        signature=signature,
        pdf_data=embedded.pdf_data,
    )


def main() -> None:
    """Recebe um PDF pelo terminal e salva sua versão carimbada e assinada."""
    parser = argparse.ArgumentParser(description="Assina um PDF com RSA-PSS/SHA-256")
    parser.add_argument("--email", required=True, help="E-mail cadastrado")
    parser.add_argument("--input", required=True, type=Path, help="PDF de entrada")
    parser.add_argument("--output", required=True, type=Path, help="PDF de saída")
    parser.add_argument("--key-id", type=int, help="Chave ativa específica (opcional)")
    args = parser.parse_args()

    # Nunca substituir o documento original nem outro arquivo já existente.
    if args.input.resolve() == args.output.resolve():
        parser.error("O PDF de saída deve ser diferente do PDF de entrada")
    if args.output.exists():
        parser.error("O arquivo de saída já existe")

    # Verificar configurações e leitura do arquivo antes de pedir a senha.
    try:
        settings = load_settings()
        source_pdf = args.input.read_bytes()
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Não foi possível preparar a solicitação: {exc}\n")
    password = getpass("Senha: ")

    output_created = False
    completed = False
    try:
        # A transação externa inclui a gravação do arquivo. Se essa escrita
        # falhar, o INSERT em signatures ainda poderá ser desfeito.
        with psycopg.connect(
            host=settings["host"],
            port=settings["port"],
            user=settings["user"],
            password=settings["password"],
            dbname=settings["database"],
        ) as connection:
            with connection.transaction():
                result = sign_document(
                    connection,
                    email=args.email,
                    password=password,
                    pdf_data=source_pdf,
                    key_id=args.key_id,
                )
                # "xb" cria o arquivo somente se o caminho ainda estiver
                # livre; isso evita sobrescrever outro documento por corrida.
                with args.output.open("xb") as output_file:
                    output_created = True
                    output_file.write(result.pdf_data)
        completed = True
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
    finally:
        # Em caso de falha, remove somente um arquivo que este processo tenha
        # criado; um arquivo preexistente nunca é apagado pelo comando.
        if output_created and not completed:
            args.output.unlink(missing_ok=True)

    print(f"PDF assinado em {args.output}; assinatura {result.signature_id}.")


# Importar o módulo não lê PDFs nem executa operações criptográficas.
if __name__ == "__main__":
    main()
