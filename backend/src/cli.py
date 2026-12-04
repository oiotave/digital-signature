import argparse
from getpass import getpass
from pathlib import Path
import sys

import psycopg
from cryptography.exceptions import InvalidTag
from psycopg.errors import UniqueViolation

from src.auth.authentication import (AuthenticationError, AuthorizationError, KeyMaterialError, authorize_signing)
from src.auth.registration import register_user
from src.database.init_db import create_database, create_schema, load_settings
from src.documents.storage import (get_user_document, list_user_documents,
                                   submit_document, verify_stored_document)
from src.keys.storage import load_master_key
from src.signatures.signing import (load_source_pdf, sign_pdf_to_file,
                                    sign_stored_pdf_to_file)
from src.signatures.verification import verify_document

_CYAN = "\033[36m"
_GREEN = "\033[32m"
_RED = "\033[31m"
_RESET = "\033[0m"

def _paint(message: str, color: str) -> str:
    if sys.stdout.isatty():
        return f"{color}{message}{_RESET}"
    return message

def _info(message: str) -> None:
    print(_paint(message, _CYAN))

def _success(message: str) -> None:
    print(_paint(f"[SUCESSO] {message}", _GREEN))

def _error(message: str) -> None:
    print(_paint(f"[ERRO] {message}", _RED))

def _prompt(message: str) -> str:
    return input(_paint(message, _CYAN))

def _section_break() -> None:
    print("\n\n", end="")

def _pause() -> None:
    if sys.stdin.isatty() and sys.stdout.isatty():
        _prompt("\nPressione Enter para voltar ao menu...")

def _connect(settings: dict[str, str | int]) -> psycopg.Connection:
    return psycopg.connect(
        host=settings["host"],
        port=settings["port"],
        user=settings["user"],
        password=settings["password"],
        dbname=settings["database"])

def _required(prompt: str) -> str:
    value = _prompt(prompt).strip()
    if not value:
        raise ValueError("Este campo é obrigatório")
    
    return value

def _password(prompt: str) -> str:
    if not sys.stdin.isatty():
        raise ValueError("Digite a senha em um terminal interativo")
    
    return getpass(_paint(prompt, _CYAN))

def _initialize_database() -> None:
    settings = load_settings()
    created = create_database(settings)
    create_schema(settings)
    action = "criado" if created else "já existente"
    _success(f"Banco {settings['database']} {action}; esquema inicial aplicado.")

def _register() -> None:
    settings = load_settings()
    load_master_key()
    name = _required("Nome: ")
    email = _required("E-mail: ")
    password = _password("Senha: ")
    
    if password != _password("Confirme a senha: "):
        raise ValueError("As senhas não coincidem")

    with _connect(settings) as connection:
        registered = register_user(connection, name=name, email=email, password=password)
    
    _success(f"Usuário {registered.user_id} cadastrado com chave {registered.key_id}.")

def _authorize() -> None:
    settings = load_settings()
    email = _required("E-mail: ")
    password = _password("Senha: ")

    with _connect(settings) as connection:
        authorized = authorize_signing(connection, email=email, password=password)
    
    _success(f"Autorizado: usuário {authorized.user_id}, chave {authorized.key_id}.")

def _sign_pdf() -> None:
    settings = load_settings()
    email = _required("E-mail: ")
    input_path = Path(_required("Caminho do PDF de entrada: ")).expanduser()
    default_output = input_path.with_name(f"{input_path.stem}_assinado.pdf")
    output_value = _prompt(f"Caminho de saída (Enter para {default_output}): ").strip()
    output_path = Path(output_value).expanduser() if output_value else default_output
    # Arquivos e configuração são conferidos antes de pedir a senha
    source_pdf = load_source_pdf(input_path, output_path)
    password = _password("Senha: ")

    result = sign_pdf_to_file(
        settings,
        email=email,
        password=password,
        pdf_data=source_pdf,
        output_path=output_path,
        source_filename=input_path.name)

    _success(f"PDF assinado em {output_path}; documento {result.document_id}, assinatura {result.signature_id}.")

def _document_id() -> int:
    """Lê um ID positivo usado nas operações sobre documentos armazenados."""
    try:
        value = int(_required("ID do documento: "))
    except ValueError as exc:
        raise ValueError("O ID do documento deve ser um inteiro positivo") from exc
    if value <= 0:
        raise ValueError("O ID do documento deve ser um inteiro positivo")
    return value

def _submit_pdf() -> None:
    """RF05: armazena o original com estado pendente."""
    settings = load_settings()
    email = _required("E-mail: ")
    path = Path(_required("Caminho do PDF para submissão: ")).expanduser()
    pdf_data = path.read_bytes()
    password = _password("Senha: ")
    with _connect(settings) as connection:
        document = submit_document(
            connection, email=email, password=password,
            filename=path.name, pdf_data=pdf_data,
        )
    _success(f"Documento {document.document_id} submetido; estado: {document.status}.")

def _list_documents() -> None:
    """RF05: mostra somente as submissões do usuário autenticado."""
    settings = load_settings()
    email = _required("E-mail: ")
    password = _password("Senha: ")
    with _connect(settings) as connection:
        documents = list_user_documents(connection, email=email, password=password)
    if not documents:
        _info("Nenhum documento submetido.")
        return
    for document in documents:
        detail = f"; assinatura {document.signature_id}" if document.signature_id else ""
        if document.signed_at is not None:
            detail += f"; assinada em {document.signed_at.isoformat()}"
        _info(f"{document.document_id}: {document.filename} — {document.status}{detail}; "
              f"submetido em {document.submitted_at.isoformat()}")

def _sign_stored_pdf() -> None:
    """Conclui a assinatura de um documento anteriormente submetido."""
    settings = load_settings()
    email = _required("E-mail: ")
    document_id = _document_id()
    default_output = Path(f"documento_{document_id}_assinado.pdf")
    output_value = _prompt(f"Caminho de saída (Enter para {default_output}): ").strip()
    output_path = Path(output_value).expanduser() if output_value else default_output
    password = _password("Senha: ")
    result = sign_stored_pdf_to_file(
        settings, email=email, password=password,
        document_id=document_id, output_path=output_path,
    )
    _success(f"Documento {document_id} assinado em {output_path}; assinatura {result.signature_id}.")

def _retrieve_document() -> None:
    """RF05: exporta uma cópia do PDF guardado sem alterar o banco."""
    settings = load_settings()
    email = _required("E-mail: ")
    document_id = _document_id()
    output_path = Path(_required("Caminho para salvar a cópia: ")).expanduser()
    password = _password("Senha: ")
    with _connect(settings) as connection:
        document = get_user_document(
            connection, email=email, password=password, document_id=document_id,
        )
    if document is None:
        raise ValueError("Documento não encontrado para este usuário")
    # A versão final é preferida; uma submissão pendente devolve o original.
    with output_path.open("xb") as output_file:
        output_file.write(document.signed_pdf or document.original_pdf)
    _success(f"Cópia do documento {document_id} salva em {output_path}.")

def _verify_stored_pdf() -> None:
    """RF06: valida o PDF associado ao ID do documento no PostgreSQL."""
    settings = load_settings()
    email = _required("E-mail: ")
    document_id = _document_id()
    password = _password("Senha: ")
    with _connect(settings) as connection:
        result = verify_stored_document(
            connection, email=email, password=password, document_id=document_id,
        )
    if result.valid:
        _success(f"Documento {document_id}: {result.reason}; assinatura {result.signature_id}; "
                 f"autor {result.user_name}; chave {result.key_id}; "
                 f"registrada em {result.created_at.isoformat()}.")
    else:
        _error(f"Documento {document_id}: {result.reason}.")

def _verify_pdf() -> None:
    """Valida um arquivo recebido usando o ID informado na assinatura."""
    settings = load_settings()
    input_path = Path(_required("Caminho do PDF assinado: ")).expanduser()
    id_text = _required("ID da assinatura: ")
    try:
        signature_id = int(id_text)
    except ValueError as exc:
        raise ValueError("O ID da assinatura deve ser um inteiro positivo") from exc

    pdf_data = input_path.read_bytes()
    with _connect(settings) as connection:
        result = verify_document(connection, pdf_data=pdf_data, signature_id=signature_id)
    if not result.valid:
        _error(f"Assinatura inválida: {result.reason}.")
        return
    _success(f"{result.reason}. Autor: {result.user_name}; "
             f"registrada em {result.created_at.isoformat()}.")

_ACTIONS = {
    "1": ("Inicializar banco de dados", _initialize_database),
    "2": ("Cadastrar usuário", _register),
    "3": ("Conferir acesso à chave", _authorize),
    "4": ("Assinar PDF", _sign_pdf),
    "5": ("Validar assinatura de PDF", _verify_pdf),
    "6": ("Submeter PDF", _submit_pdf),
    "7": ("Consultar documentos", _list_documents),
    "8": ("Assinar documento submetido", _sign_stored_pdf),
    "9": ("Recuperar documento", _retrieve_document),
    "10": ("Verificar assinatura armazenada", _verify_stored_pdf),
}

def main() -> None:
    argparse.ArgumentParser(description="CLI interativa de assinatura digital de PDFs").parse_args()
    while True:
        _info("Assinatura digital de documentos\n"
              "1. Inicializar banco de dados\n"
              "2. Cadastrar usuário\n"
              "3. Conferir acesso à chave\n"
              "4. Assinar PDF\n"
              "5. Validar assinatura de PDF\n"
              "6. Submeter PDF\n"
              "7. Consultar documentos\n"
              "8. Assinar documento submetido\n"
              "9. Recuperar documento\n"
              "10. Verificar assinatura armazenada\n"
              "0. Sair")
        
        try:
            choice = _prompt("Escolha uma opção: ").strip()
            _section_break()
            
            if choice == "0":
                _info("Até logo.")
                return

            action = _ACTIONS.get(choice)
            
            if action is None:
                _error("Opção inválida.")
            else:
                title, run = action
                _info(title)
                run()

        except (EOFError, KeyboardInterrupt):
            _info("\nAté logo.")
            return
        
        except UniqueViolation:
            _error("E-mail já cadastrado.")
        
        except AuthenticationError:
            _error("Credenciais inválidas.")
        
        except AuthorizationError:
            _error("Chave indisponível para assinatura.")
        
        except (KeyMaterialError, InvalidTag):
            _error("Não foi possível usar a chave privada.")
        
        except ValueError as exc:
            _error(f"Operação inválida: {exc}")
        
        except OSError as exc:
            _error(f"Falha ao acessar arquivo: {exc}")
        
        except psycopg.Error:
            _error("Falha ao acessar o PostgreSQL.")

        try:
            _pause()
        except (EOFError, KeyboardInterrupt):
            _info("\nAté logo.")
            return
        _section_break()

if __name__ == "__main__":
    main()
