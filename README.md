# Assinador Digital

Aplicação web local para cadastrar usuários, assinar PDFs e verificar a autenticidade de assinaturas incorporadas. O backend usa Python e PostgreSQL; o front usa HTML, CSS e JavaScript modular, servido pelo mesmo processo Python. As operações do usuário são feitas pela interface, sem menu de CLI.

## Iniciar

1. Configure as credenciais do PostgreSQL em `backend/config/database.ini`, usando [`backend/config/database.ini.example`](backend/config/database.ini.example) como modelo. Configure a chave mestra AES-256-GCM em `backend/.env`, seguindo [`backend/.env.example`](backend/.env.example). Mantenha os arquivos locais fora do Git.
2. Instale as dependências no ambiente virtual, caso ainda não tenha feito isso:

   ```bash
   python3 -m venv backend/.venv
   backend/.venv/bin/python -m pip install -e backend
   ```

3. Inicie o servidor:

   ```bash
   backend/.venv/bin/python -m src
   ```

4. Abra [http://localhost:8765/](http://localhost:8765/) no navegador.

O servidor cria o banco e aplica o esquema idempotente ao iniciar. Pare qualquer servidor estático antigo que esteja usando a porta 8765 antes de iniciar. Se as credenciais, a chave mestra ou o PostgreSQL estiverem indisponíveis, ele informa a falha no terminal e não publica a aplicação. O comando `python3 -m http.server --directory front` mostra apenas arquivos estáticos e não executa a API.

Veja [`backend/README.md`](backend/README.md) para o funcionamento e a segurança da API e [`front/README.md`](front/README.md) para as páginas da interface.
