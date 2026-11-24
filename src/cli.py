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
from src.keys.storage import load_master_key
from src.signatures.signing import load_source_pdf, sign_pdf_to_file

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

def _key_id() -> int | None:
    value = _prompt("ID da chave (Enter para usar a ativa mais recente): ").strip()
    if not value:
        return None
    
    try:
        key_id = int(value)
    
    except ValueError as exc:
        raise ValueError("O ID da chave deve ser um número inteiro positivo") from exc
    
    if key_id <= 0:
        raise ValueError("O ID da chave deve ser um número inteiro positivo")
    
    return key_id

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
    key_id = _key_id()
    password = _password("Senha: ")

    with _connect(settings) as connection:
        authorized = authorize_signing(connection, email=email, password=password, key_id=key_id)
    
    _success(f"Autorizado: usuário {authorized.user_id}, chave {authorized.key_id}.")

def _sign_pdf() -> None:
    settings = load_settings()
    email = _required("E-mail: ")
    input_path = Path(_required("Caminho do PDF de entrada: ")).expanduser()
    default_output = input_path.with_name(f"{input_path.stem}_assinado.pdf")
    output_value = _prompt(f"Caminho de saída (Enter para {default_output}): ").strip()
    output_path = Path(output_value).expanduser() if output_value else default_output
    key_id = _key_id()
    
    # Arquivos e configuração são conferidos antes de pedir a senha
    source_pdf = load_source_pdf(input_path, output_path)
    password = _password("Senha: ")

    result = sign_pdf_to_file(
        settings,
        email=email,
        password=password,
        pdf_data=source_pdf,
        output_path=output_path,
        key_id=key_id)

    _success(f"PDF assinado em {output_path}; assinatura {result.signature_id}.")

_ACTIONS = {
    "1": ("Inicializar banco de dados", _initialize_database),
    "2": ("Cadastrar usuário", _register),
    "3": ("Conferir acesso à chave", _authorize),
    "4": ("Assinar PDF", _sign_pdf),
}

def main() -> None:
    argparse.ArgumentParser(description="CLI interativa de assinatura digital de PDFs").parse_args()
    while True:
        _info("Assinatura digital de documentos\n"
              "1. Inicializar banco de dados\n"
              "2. Cadastrar usuário\n"
              "3. Conferir acesso à chave\n"
              "4. Assinar PDF\n"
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
