"""Inicializa o banco PostgreSQL e seu esquema relacional.

Este módulo é executável com ``python -m src.database.init_db``.
Ele só cria banco, tabelas e índices. A leitura do arquivo local de credenciais
fica aqui para que os demais módulos não precisem conhecer o usuário admin.
"""

from configparser import ConfigParser
from pathlib import Path

import psycopg
from psycopg import sql


# A configuração fica na raiz do projeto, fora do pacote importável.
ROOT = Path(__file__).resolve().parents[2]
# Arquivo local ignorado pelo Git; o arquivo .example documenta as opções.
CONFIG_FILE = ROOT / "config" / "database.ini"
# SQL versionado junto ao pacote para manter o esquema visível e editável.
SCHEMA_FILE = Path(__file__).with_name("schema.sql")
# Colunas aceitas pela versão atual. Esta lista detecta bancos criados com a
# primeira versão do projeto, na qual havia key_pairs e documents.
EXPECTED_COLUMNS = {
    "users": {"id", "name", "email", "password_hash"},
    "user_keys": {
        "id", "user_id", "public_key", "encrypted_private_key", "created_at", "revoked_at"
    },
    "signatures": {
        "id", "user_id", "document_hash", "signature", "key_id", "created_at"
    },
}


def load_settings() -> dict[str, str | int]:
    """Lê e valida a configuração local de conexão.

    Returns:
        Mapeamento com host, porta, usuário, senha, banco alvo e banco de
        manutenção usado para executar CREATE DATABASE.

    Raises:
        ValueError: Se o arquivo não existir, a seção estiver incompleta ou
            a senha ainda for o valor de exemplo.
    """
    # Desabilitar interpolação permite senhas que contenham o caractere %.
    config = ConfigParser(interpolation=None)
    # A seção [postgres] distingue estas credenciais de futuras configurações.
    if not config.read(CONFIG_FILE) or "postgres" not in config:
        raise ValueError(f"Configure a seção [postgres] em {CONFIG_FILE}")

    section = config["postgres"]
    # Port pode usar o padrão 5432; os demais campos são obrigatórios.
    required = ("host", "user", "password", "database", "maintenance_database")
    missing = [name for name in required if not section.get(name, "").strip()]
    if missing:
        raise ValueError(f"Preencha em {CONFIG_FILE}: {', '.join(missing)}")
    if section["password"] == "SUA_SENHA_AQUI":
        raise ValueError(f"Substitua a senha de exemplo em {CONFIG_FILE}")

    # getint valida a porta antes de tentar a conexão com o servidor.
    return {
        "host": section["host"],
        "port": section.getint("port", fallback=5432),
        "user": section["user"],
        "password": section["password"],
        "database": section["database"],
        "maintenance_database": section["maintenance_database"],
    }


def create_database(settings: dict[str, str | int]) -> bool:
    """Cria o banco da aplicação se ele ainda não existir.

    A conexão inicial usa maintenance_database porque não é possível abrir
    uma conexão com o banco alvo antes de ele ser criado. CREATE DATABASE
    precisa ser executado fora de uma transação, daí autocommit=True.

    Returns:
        True se o banco foi criado nesta chamada; False se já existia.
    """
    # Esta conexão tem apenas a finalidade de inspecionar/criar o banco alvo.
    with psycopg.connect(
        host=settings["host"],
        port=settings["port"],
        user=settings["user"],
        password=settings["password"],
        dbname=settings["maintenance_database"],
        autocommit=True,
    ) as connection:
        # O nome do banco é passado como valor parametrizado na consulta.
        exists = connection.execute(
            "SELECT 1 FROM pg_database WHERE datname = %s",
            (settings["database"],),
        ).fetchone()
        if exists:
            return False
        # Identificadores SQL não podem usar %s: sql.Identifier faz o escape.
        connection.execute(
            sql.SQL("CREATE DATABASE {}").format(sql.Identifier(str(settings["database"])))
        )
    return True


def create_schema(settings: dict[str, str | int]) -> None:
    """Aplica o SQL inicial somente a um banco compatível.

    As verificações impedem que CREATE TABLE IF NOT EXISTS esconda tabelas
    antigas ou colunas divergentes. O contexto da conexão confirma a transação
    ao final ou a desfaz caso alguma verificação ou comando falhe.
    """
    # Ler o SQL antes da conexão evita abrir transação se o arquivo não existir.
    schema = SCHEMA_FILE.read_text(encoding="utf-8")
    # Aqui a conexão já aponta para o banco da aplicação.
    with psycopg.connect(
        host=settings["host"],
        port=settings["port"],
        user=settings["user"],
        password=settings["password"],
        dbname=settings["database"],
    ) as connection:
        # Estas duas tabelas pertenciam à versão anterior e não são apagadas
        # automaticamente para preservar quaisquer dados que já contenham.
        legacy_tables = connection.execute(
            "SELECT to_regclass('key_pairs'), to_regclass('documents')"
        ).fetchone()
        if any(legacy_tables):
            raise ValueError(
                "O banco contém tabelas do esquema anterior. Migre os dados antes "
                "de aplicar o novo esquema. Nenhuma tabela será removida automaticamente."
            )

        # A estrutura existente deve coincidir com a lista de campos atual.
        columns = connection.execute(
            """SELECT table_name, column_name
               FROM information_schema.columns
               WHERE table_schema = current_schema()
                 AND table_name IN ('users', 'user_keys', 'signatures')"""
        ).fetchall()
        for table, expected in EXPECTED_COLUMNS.items():
            # Tabela ausente resulta em conjunto vazio e pode ser criada.
            actual = {column for name, column in columns if name == table}
            if actual and actual != expected:
                raise ValueError(
                    f"A tabela {table} já existe com colunas diferentes. "
                    "Migre o esquema antes de executar o inicializador."
                )
        # Todas as tabelas e índices são aplicados na mesma transação.
        connection.execute(schema)


def main() -> None:
    """Executa a sequência de inicialização e informa o resultado."""
    # As credenciais são lidas apenas quando o comando é executado.
    settings = load_settings()
    created = create_database(settings)
    # Em uma execução repetida, esta etapa reaplica apenas comandos idempotentes.
    create_schema(settings)
    action = "criado" if created else "já existente"
    print(f"Banco {settings['database']} {action}; esquema inicial aplicado.")


# Importar o módulo não cria nem altera o banco por acidente.
if __name__ == "__main__":
    main()

