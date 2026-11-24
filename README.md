# Assinatura digital de documentos

Estrutura inicial do projeto de Segurança Computacional em Python e PostgreSQL. A pasta raiz continua sendo `digital-signature`; o pacote Python importável agora se chama `src`. Estão implementados a criação do banco, o cadastro com geração de par RSA-3072 (RF01), o armazenamento cifrado da chave privada (RF02), a autenticação (RF07), o carimbo visual (RF10) e a assinatura de PDFs (RF03). A validação de assinaturas recebidas (RF04) ainda será desenvolvida.

## Estrutura

```text
digital-signature/              Pasta raiz do projeto.
  .env                          Chave mestra local (não versionada).
  pyproject.toml                 Metadados e dependências Python.
  config/                       Configuração local de conexão com o PostgreSQL.
  src/                          Pacote principal da aplicação Python.
    cli.py                      Menu interativo das funcionalidades disponíveis.
    __main__.py                 Entrada para `python -m src`.
    auth/                       Cadastro e autorização de acesso à chave de assinatura.
    keys/                       Proteção AES-256-GCM das chaves privadas.
    documents/                  Validação e carimbo visual de PDFs; futuro armazenamento.
    signatures/                 Assinatura CMS incorporada ao PDF; futura verificação.
    database/                   Inicializador do banco e esquema SQL.
  tests/                        Testes locais (ignorados pelo Git).
```

O esquema em `src/database/schema.sql` contém exatamente as três tabelas solicitadas: `users`, `user_keys` e `signatures`. `document_hash` guarda os 32 bytes de SHA-256 dos trechos indicados pelo `/ByteRange` da assinatura PDF; `signature` guarda uma cópia dos bytes RSA-PSS que também estão no CMS incorporado. `public_key` foi definido como texto para uma chave em formato PEM. O campo `encrypted_private_key` contém versão (`DSK1`), nonce aleatório de 12 bytes, texto cifrado e tag de autenticação de AES-256-GCM em um único valor binário. O identificador do usuário e a chave pública são autenticados como dados associados; alterar qualquer um impede a decifragem.

Este esquema guarda metadados e uma cópia da assinatura, mas **não armazena o PDF**. O próprio arquivo de saída contém a assinatura criptográfica. Para consultar ou recuperar documentos posteriormente (RF05/RF06), será necessário definir onde esses arquivos serão guardados. O carimbo é aplicado antes da assinatura incorporada.

## Preparação

1. Tenha Python 3.11 ou superior e um servidor PostgreSQL em execução.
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

O usuário PostgreSQL configurado precisa ter permissão `CREATEDB` para criar o banco. Se o banco já existir, precisa apenas de permissão para criar tabelas e índices nele. O comando pode ser executado novamente para um banco com o esquema atual: não recria o banco nem apaga dados existentes. Se encontrar tabelas da versão anterior (`key_pairs` ou `documents`) ou colunas incompatíveis, ele para antes de alterar o esquema. Dados existentes exigem uma migração planejada separadamente.

## CLI interativa

Depois de configurar o banco, execute `.venv/bin/digital-signature`. Configure a chave mestra antes de usar as opções **2**, **3** ou **4**. O menu reúne as operações já implementadas:

```text
1. Inicializar banco de dados
2. Cadastrar usuário
3. Conferir acesso à chave
4. Assinar PDF
0. Sair
```

O cadastro solicita nome, e-mail e senha. A conferência de acesso e a assinatura pedem o e-mail, uma chave opcional e a senha novamente; a CLI não mantém uma sessão autenticada entre operações. Para assinar, informe o PDF de entrada e, se quiser, o caminho de saída. Sem um caminho de saída, o arquivo recebe o sufixo `_assinado.pdf`. A CLI recusa sobrescrever um arquivo existente. As senhas são solicitadas em um terminal interativo, sem aparecer na linha de comando.

A CLI separa o menu e as operações com linhas em branco. Em um terminal interativo, mensagens informativas aparecem em ciano, sucessos em verde e falhas em vermelho. O resultado permanece visível até pressionar Enter para voltar ao menu. Em saídas redirecionadas, a CLI omite cores e pausa.

Os comandos individuais descritos abaixo continuam disponíveis para uso direto e diagnóstico.

## Chave mestra e RF02

Antes de gravar uma chave privada, defina `DIGITAL_SIGNATURE_MASTER_KEY` com uma chave aleatória de 32 bytes codificada em Base64. Gere um valor com `python3 -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())'`, guarde-o em um gerenciador de segredos e carregue-o no ambiente de execução. Ele não deve ser colocado no banco, no repositório ou em `config/database.ini`. Se a chave mestra for perdida, as chaves privadas armazenadas não poderão ser recuperadas.

Para desenvolvimento local, você pode guardá-la em `.env` na raiz do projeto:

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

O comando pede a senha sem exibi-la. `authenticate_user(...)` consulta o hash pelo e-mail normalizado e verifica a senha com Argon2id; usuário inexistente e senha incorreta recebem a mesma mensagem. `authorize_signing(...)` só depois procura uma chave do próprio usuário com `revoked_at IS NULL`. Sem `--key-id`, usa a chave ativa mais recente; com `--key-id`, exige que o ID pertença ao mesmo usuário. A chave privada é decifrada somente após essas verificações. A função retorna o objeto RSA em memória para uso interno, nunca para ser enviado ao usuário.

Esse comando apenas confirma a autorização. A operação de assinatura descrita abaixo chama `authorize_signing(...)` **em cada solicitação** antes de assinar, sem aceitar uma chave previamente liberada pelo cliente. Não há sessão persistente nesta interface de terminal.

## Carimbo visual e assinatura de PDF (RF10 e RF03)

Depois de cadastrar um usuário e definir `DIGITAL_SIGNATURE_MASTER_KEY`, assine um PDF com:

```bash
.venv/bin/python -m src.signatures.signing --email pessoa@example.com --input /caminho/original.pdf --output /caminho/assinado.pdf
```

O comando solicita a senha sem exibi-la e permite selecionar uma chave ativa específica com `--key-id`. Cada execução autentica o usuário, confirma a posse da chave, acrescenta uma página final com `Documento assinado digitalmente por {usuário}` e incorpora um campo de assinatura CMS ao PDF com RSA-PSS/SHA-256. Tanto o carimbo quanto a assinatura são acrescentados por revisões incrementais: os bytes do PDF original continuam no início do arquivo. Um único registro é gravado em `signatures`, com autor, chave, hash, cópia dos bytes RSA da assinatura e horário do servidor. O arquivo de saída não substitui um arquivo existente.

A assinatura fica **dentro do PDF** (campo `/Sig`, CMS em `/Contents`). O `/ByteRange` cobre o documento assinado, exceto o próprio espaço de `/Contents`; por isso `document_hash` não é o SHA-256 do arquivo inteiro. Um leitor de PDF consegue encontrar e verificar essa assinatura. O certificado X.509 é autoassinado, criado durante a operação com a chave já cadastrada: leitores externos poderão indicar que a identidade não é confiável até que exista uma cadeia de confiança própria. O sistema ainda não emite certificados por uma autoridade reconhecida e não afirma conformidade PAdES. Guarde o arquivo entregue e seu ID de assinatura; alterar bytes cobertos pela assinatura invalida a integridade. PDFs criptografados e PDFs que já possuam assinatura incorporada não são aceitos neste fluxo. A fonte embutida no carimbo cobre nomes com caracteres latinos; se o nome tiver um caractere sem glifo, o comando falha em vez de entregar um carimbo incompleto.

