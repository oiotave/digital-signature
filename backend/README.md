# Assinatura digital de documentos

Aplicação Python e PostgreSQL do projeto de Segurança Computacional. Esta pasta é `digital-signature/backend`; o pacote Python importável se chama `src`. O fluxo implementa cadastro e chaves (RF01/RF02), assinatura e validação de PDFs (RF03/RF04), submissão e consulta de documentos armazenados (RF05/RF06), autenticação (RF07), atribuição e horário (RF08/RF09) e carimbo visual (RF10). A interface web independente fica em `../front`.

## Estrutura

```text
backend/                      Raiz da aplicação Python.
  .env                          Chave mestra local (não versionada).
  pyproject.toml                 Metadados e dependências Python.
  config/                       Configuração local de conexão com o PostgreSQL.
  src/                          Pacote principal da aplicação Python.
    cli.py                      Menu interativo das funcionalidades disponíveis.
    __main__.py                 Entrada para `python -m src`.
    auth/                       Cadastro e autorização de acesso à chave de assinatura.
    keys/                       Proteção AES-256-GCM das chaves privadas.
    documents/                  Carimbo e armazenamento dos PDFs no PostgreSQL.
    signatures/                 Assinatura CMS, validação e metadados.
    database/                   Inicializador do banco e esquema SQL.
  tests/                        Testes locais (ignorados pelo Git).
```

O esquema em `src/database/schema.sql` contém `users`, `user_keys`, `signatures` e `documents`. Um índice único em `user_keys.user_id` limita cada usuário a um único par de chaves, inclusive após revogação. `document_hash` guarda os 32 bytes de SHA-256 dos trechos indicados pelo `/ByteRange` da assinatura PDF; `signature` guarda uma cópia dos bytes RSA-PSS que também estão no CMS incorporado. `public_key` é texto PEM. `encrypted_private_key` contém o envelope AES-256-GCM. A tabela `documents` guarda o PDF original e, depois da assinatura, o PDF final e `signature_id`.

O estado de cada documento é derivado do banco: `pendente` quando `signature_id` e `signed_pdf` estão vazios, `assinado` quando ambos estão presentes. O PDF de saída também contém a assinatura criptográfica. Assinaturas criadas antes da tabela `documents` continuam em `signatures`, mas seus PDFs antigos não podem ser recuperados do banco sem uma importação separada.

## Preparação

1. Entre na pasta `backend/` e tenha Python 3.11 ou superior e um servidor PostgreSQL em execução.
2. Crie um ambiente virtual e instale o projeto e suas dependências:

   ```bash
   python3 -m venv .venv
   .venv/bin/python -m pip install -e .
   ```

3. **Edite `config/database.ini`** e substitua `SUA_SENHA_AQUI` pela sua senha. Ajuste também `host`, `port`, `user` e `database` conforme o seu servidor. `maintenance_database` é o banco existente usado para executar `CREATE DATABASE`, normalmente `postgres`. O arquivo local de credenciais está no `.gitignore`; `config/database.ini.example` é o modelo sem segredos.
4. Abra a CLI e escolha a opção **1** para inicializar o banco:

   ```bash
   .venv/bin/digital-signature
   ```

   Também é possível iniciar o mesmo menu com `.venv/bin/python -m src`.

O usuário PostgreSQL configurado precisa ter permissão `CREATEDB` para criar o banco. Se o banco já existir, precisa apenas de permissão para criar tabelas e índices nele. O comando pode ser executado novamente: cria `documents` quando ausente, sem apagar dados. Se encontrar `key_pairs` do esquema antigo, uma tabela `documents` com colunas incompatíveis ou usuários com mais de uma chave, ele para para permitir uma migração planejada.

## CLI interativa

Depois de configurar o banco, execute `.venv/bin/digital-signature`. Configure a chave mestra antes de usar as opções **2**, **3**, **4** ou **8**. A validação da opção **5** usa somente dados públicos e o registro do banco:

```text
1. Inicializar banco de dados
2. Cadastrar usuário
3. Conferir acesso à chave
4. Assinar PDF
5. Validar assinatura de PDF
6. Submeter PDF
7. Consultar documentos
8. Assinar documento submetido
9. Recuperar documento
10. Verificar assinatura armazenada
0. Sair
```

O cadastro solicita nome, e-mail e senha. A conferência de acesso e a assinatura pedem o e-mail e a senha novamente; a CLI não mantém uma sessão autenticada entre operações. Para assinar, informe o PDF de entrada e, se quiser, o caminho de saída. Sem um caminho de saída, o arquivo recebe o sufixo `_assinado.pdf`. A CLI recusa sobrescrever um arquivo existente. As senhas são solicitadas em um terminal interativo, sem aparecer na linha de comando. Para validar um PDF recebido, informe o arquivo e o ID da assinatura. Para RF05/RF06, use o ID do documento mostrado na submissão ou assinatura.

A CLI separa o menu e as operações com linhas em branco. Em um terminal interativo, mensagens informativas aparecem em ciano, sucessos em verde e falhas em vermelho. O resultado permanece visível até pressionar Enter para voltar ao menu. Em saídas redirecionadas, a CLI omite cores e pausa.

Os comandos individuais descritos abaixo continuam disponíveis para uso direto e diagnóstico.

## Chave mestra e RF02

Antes de gravar uma chave privada, defina `DIGITAL_SIGNATURE_MASTER_KEY` com uma chave aleatória de 32 bytes codificada em Base64. Gere um valor com `python3 -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())'`, guarde-o em um gerenciador de segredos e carregue-o no ambiente de execução. Ele não deve ser colocado no banco, no repositório ou em `config/database.ini`. Se a chave mestra for perdida, as chaves privadas armazenadas não poderão ser recuperadas.

Para desenvolvimento local, você pode guardá-la em `.env` na raiz do backend:

```bash
cp .env.example .env
chmod 600 .env
```

Abra `.env` no editor e substitua `COLE_SUA_CHAVE_BASE64_AQUI` pelo valor gerado. O arquivo `.env` está no `.gitignore` e é lido automaticamente quando `DIGITAL_SIGNATURE_MASTER_KEY` não estiver definida no ambiente. Uma variável já definida no ambiente tem prioridade. O programa recusa usar `.env` se outros usuários puderem lê-lo.

Como alternativa ao arquivo local, no mesmo terminal em que executará o cadastro ou a assinatura, carregue o valor sem gravá-lo no histórico do shell:

```bash
read -rsp 'Chave mestra em Base64: ' DIGITAL_SIGNATURE_MASTER_KEY
echo
export DIGITAL_SIGNATURE_MASTER_KEY
```

`DIGITAL_SIGNATURE_MASTER_KEY` é o **nome fixo** da variável de ambiente; a sequência Base64 é seu **valor**. Não substitua a constante `MASTER_KEY_ENV` no código pela chave.

`src/keys/storage.py` expõe `store_user_key(connection, user_id=..., public_key=..., private_key_pem=...)`. A função recebe um par RSA-3072 em PEM já gerado, verifica que as chaves correspondem, cifra a chave privada antes de executar `INSERT` e devolve o ID da linha. O usuário correspondente deve existir; a transação e o fechamento da conexão ficam a cargo de quem chama. `decrypt_private_key(...)` permite recuperar o PEM em memória para a operação de assinatura. A geração do par ocorre durante o cadastro.

## Cadastro de usuários (RF01)

Depois de inicializar o banco e definir `DIGITAL_SIGNATURE_MASTER_KEY`, execute:

```bash
.venv/bin/python -m src.auth.registration --name "Nome da Pessoa" --email pessoa@example.com
```

O comando solicita e confirma a senha sem exibi-la. Ele grava somente o hash Argon2id da senha, gera automaticamente um par RSA-3072 e armazena a chave privada cifrada pelo RF02. Os registros em `users` e `user_keys` são gravados na mesma transação; falhas cancelam o cadastro inteiro. O e-mail é normalizado para minúsculas. O cadastro, por si, não autentica o usuário; essa verificação é feita pelo RF07.

O módulo `src/auth/registration.py` também expõe `register_user(connection, name=..., email=..., password=...)` para integração futura com outra interface. O retorno contém apenas IDs e chave pública.

## Autenticação e autorização (RF07)

Para testar uma solicitação de acesso a uma chave ativa pelo terminal, após configurar o banco e `DIGITAL_SIGNATURE_MASTER_KEY`, execute:

```bash
.venv/bin/python -m src.auth.authentication --email pessoa@example.com
```

O comando pede a senha sem exibi-la. `authenticate_user(...)` consulta o hash pelo e-mail normalizado e verifica a senha com Argon2id; usuário inexistente e senha incorreta recebem a mesma mensagem. `authorize_signing(...)` só depois procura a única chave do próprio usuário com `revoked_at IS NULL`. Não é necessário informar ID de chave. A chave privada é decifrada somente após essas verificações. A função retorna o objeto RSA em memória para uso interno, nunca para ser enviado ao usuário.

Esse comando apenas confirma a autorização. A operação de assinatura descrita abaixo chama `authorize_signing(...)` **em cada solicitação** antes de assinar, sem aceitar uma chave previamente liberada pelo cliente. Não há sessão persistente nesta interface de terminal.

## Carimbo visual e assinatura de PDF (RF10 e RF03)

Depois de cadastrar um usuário e definir `DIGITAL_SIGNATURE_MASTER_KEY`, assine um PDF com:

```bash
.venv/bin/python -m src.signatures.signing --email pessoa@example.com --input /caminho/original.pdf --output /caminho/assinado.pdf
```

O comando solicita a senha sem exibi-la e usa automaticamente a única chave ativa do usuário. Cada execução autentica o usuário, confirma a posse da chave, acrescenta uma página final com `Documento assinado digitalmente por {usuário}` em texto preto pequeno no canto inferior esquerdo e incorpora um campo de assinatura CMS ao PDF com RSA-PSS/SHA-256. Tanto o carimbo quanto a assinatura são acrescentados por revisões incrementais: os bytes do PDF original continuam no início do arquivo. Um registro é gravado em `signatures` e outro em `documents`, com original e versão assinada, na mesma transação. O arquivo de saída não substitui um arquivo existente.

A assinatura fica **dentro do PDF** (campo `/Sig`, CMS em `/Contents`). O `/ByteRange` cobre o documento assinado, exceto o próprio espaço de `/Contents`; por isso `document_hash` não é o SHA-256 do arquivo inteiro. Um leitor de PDF consegue encontrar e verificar essa assinatura. O certificado X.509 é autoassinado, criado durante a operação com a chave já cadastrada: leitores externos poderão indicar que a identidade não é confiável até que exista uma cadeia de confiança própria. O sistema ainda não emite certificados por uma autoridade reconhecida e não afirma conformidade PAdES. Guarde o arquivo entregue e seu ID de assinatura; alterar bytes cobertos pela assinatura invalida a integridade. PDFs criptografados e PDFs que já possuam assinatura incorporada não são aceitos neste fluxo. A fonte embutida no carimbo cobre nomes com caracteres latinos; se o nome tiver um caractere sem glifo, o comando falha em vez de entregar um carimbo incompleto.

## Atribuição e horário (RF08 e RF09)

Cada registro em `signatures` guarda `user_id`, `key_id` e `created_at`. A chave estrangeira composta garante que a chave pertence ao usuário registrado como autor. `created_at` é `TIMESTAMPTZ`; na assinatura, o horário é obtido do PostgreSQL por `clock_timestamp()` e retornado junto com o ID da operação.

`src.signatures.metadata.get_signature_attribution(connection, signature_id=...)` consulta o nome do autor, a chave pública usada e a data/hora da assinatura. Essa consulta lê apenas metadados do banco; a validação criptográfica é feita pelo RF04 abaixo.

## Validação de assinaturas (RF04)

Na opção **5** da CLI, informe o PDF recebido e o ID da assinatura apresentado após a operação de assinatura. O comando equivalente é:

```bash
.venv/bin/python -m src.signatures.verification --input /caminho/assinado.pdf --signature-id 56
```

`verify_document(connection, pdf_data=..., signature_id=...)` confere se há exatamente uma assinatura CMS, se ela usa RSA-PSS/SHA-256, se cobre o arquivo inteiro, se a assinatura criptográfica é válida e se o hash, os bytes da assinatura e a chave pública do certificado correspondem ao registro no PostgreSQL. Mudanças no conteúdo assinado, alterações acrescentadas após a assinatura e PDFs sem assinatura são recusados. Um resultado inválido informa o motivo sem alterar o arquivo.

O certificado incluído no PDF é autoassinado. O RF04 usa a chave pública registrada no banco como referência de autoria; a validação não estabelece confiança pública por uma autoridade certificadora nem fornece carimbo de tempo certificado. O ID e o registro correspondente no PostgreSQL são necessários neste fluxo.

## Documentos armazenados (RF05 e RF06)

Use a opção **6** para submeter um PDF sem assiná-lo imediatamente. Ele fica `pendente` no PostgreSQL. A opção **7** lista somente os documentos do usuário autenticado, com ID, nome, estado, data de submissão e, quando houver, ID e data da assinatura. A opção **8** assina uma submissão pendente: o banco passa a guardar o PDF final e o vínculo com uma linha de `signatures`. A opção **9** salva uma cópia local do PDF assinado ou, se ainda estiver pendente, do original. A opção **10** recupera a versão assinada do banco, executa o RF04 sobre ela e mostra autor, chave e horário quando a assinatura for válida; não aceita um arquivo externo em seu lugar.

As funções correspondentes são `submit_document`, `list_user_documents`, `get_user_document` e `verify_stored_document` em `src.documents.storage`, além de `sign_stored_pdf_to_file` em `src.signatures.signing`. As consultas de conteúdo exigem e-mail e senha e filtram o documento pelo ID do usuário autenticado. O PDF é armazenado em `BYTEA`; cópias locais não são a fonte de consulta. Não há importação automática de PDFs assinados antes desta mudança de esquema.

