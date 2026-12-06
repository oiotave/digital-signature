# Backend do Assinador Digital

O processo Python serve a interface em `http://localhost:8765/` e expõe a API em `/api/` no mesmo endereço. Ele escuta apenas em `127.0.0.1`, inicializa o banco PostgreSQL e aplica o esquema idempotente ao iniciar. O menu interativo anterior permanece no código para referência, mas não é necessário para operar esta versão.

## Preparação

1. Use Python 3.11 ou superior e inicie o PostgreSQL.
2. Configure `config/database.ini` com host, porta, usuário, senha, banco da aplicação e banco de manutenção. O modelo é [`config/database.ini.example`](config/database.ini.example). O usuário precisa poder criar o banco caso ele ainda não exista; se já existir, precisa criar tabelas e índices nele.
3. Configure `DIGITAL_SIGNATURE_MASTER_KEY` em `backend/.env` ou no ambiente, conforme [`.env.example`](.env.example). O valor é uma chave aleatória de 32 bytes em Base64. Guarde o `.env` com permissão `600`. Se essa chave for perdida, não será possível recuperar as chaves privadas já armazenadas.
4. Instale e execute a aplicação a partir da raiz do repositório:

   ```bash
   python3 -m venv backend/.venv
   backend/.venv/bin/python -m pip install -e backend
   backend/.venv/bin/python -m src
   ```

Depois abra `http://localhost:8765/`. O script instalado `backend/.venv/bin/digital-signature` também inicia o servidor web; ele não abre o antigo menu.

## Fluxos na interface

- **Cadastrar:** cria `users` e a única chave RSA-3072 do usuário na mesma transação. A senha é armazenada com Argon2id, e a chave privada é cifrada com AES-256-GCM antes de chegar ao banco.
- **Entrar:** cria uma sessão aleatória em memória do servidor, com cookie `HttpOnly` e `SameSite=Strict`. As requisições que alteram dados exigem token CSRF. A senha não fica em `sessionStorage` nem em `localStorage`.
- **Assinar:** pede a senha novamente por operação, acrescenta o carimbo visual, calcula SHA-256 sobre o `/ByteRange`, incorpora assinatura RSA-PSS/CMS ao PDF e grava original, PDF final e metadados em uma transação. A interface oferece o download do PDF final e apresenta o ID como metadado.
- **Enviar para depois:** grava um PDF pendente. No Perfil, o dono pode assiná-lo, baixá-lo ou consultar seu estado.
- **Validar:** recebe somente o PDF. Localiza o registro pelos bytes da assinatura RSA-PSS incorporada ao CMS, compara hash, assinatura e chave pública com o PostgreSQL, valida RSA-PSS e exige cobertura do arquivo inteiro. Se não houver um registro único, informa a impossibilidade de vincular o PDF a uma assinatura cadastrada. A tela apresenta o motivo da falha e os dados reais da Visão técnica.
- **Perfil:** lista apenas os documentos do usuário autenticado e permite baixar e verificar a versão armazenada.

O certificado X.509 embutido é autoassinado. A identidade é associada à chave pública cadastrada no banco; a aplicação não estabelece confiança pública por uma autoridade certificadora. O horário exibido vem do PostgreSQL e não constitui carimbo de tempo certificado.

## Arquivos

```text
backend/
  config/database.ini             Credenciais locais do PostgreSQL; ignoradas pelo Git.
  .env                            Chave mestra local; ignorada pelo Git.
  src/auth/                       Cadastro, Argon2id e autorização de assinatura.
  src/keys/                       Cifragem AES-256-GCM da chave privada.
  src/documents/                  Submissões, consulta e carimbo visual.
  src/signatures/                 CMS incorporado e verificação criptográfica.
  src/database/                   Inicialização e esquema SQL.
  src/web/server.py               Servidor HTTP, sessões e rotas da API.
  src/web/diagnostics.py          Dados reais para a Visão técnica.
```

O servidor limita PDFs a 25 MB, aceita apenas requisições locais e serve somente a pasta `front/` como arquivos públicos. Sessões expiram após oito horas ou ao sair. Reiniciar o servidor encerra as sessões em memória. Para acesso em outra máquina ou publicação, é necessário configurar HTTPS, autenticação e implantação apropriadas antes de alterar o endereço de escuta.
