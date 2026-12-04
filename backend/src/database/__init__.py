"""
Estrutura e inicialização do banco PostgreSQL.

init_db.py lê as credenciais locais em config/database.ini e cria somente o
banco, as tabelas e os índices. Pode ser executado por
'python -m src.database.init_db'; importar o pacote não cria o banco.

schema.sql contém o esquema relacional versionado junto ao pacote. Os outros
módulos obtêm suas configurações de conexão pela função load_settings, sem
precisar conhecer a lógica de inicialização.

A tabela documents guarda PDFs originais, versões assinadas e o vínculo com
signatures; registros antigos de assinaturas não são convertidos em PDFs.
"""

