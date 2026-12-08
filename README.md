# Assinatura digital de documentos

Repositório do projeto final da disciplina de **Segurança Computacional** do curso de Ciência da Computação da Universidade Federal da Paraíba (UFPB). Este trabalho apresenta um sistema web local para assinatura digital de documentos PDF. Nele, é possível cadastrar usuários, assinar arquivos e verificar a integridade de PDFs assinados.

As assinaturas RSA-PSS são incorporadas aos PDFs; senhas e chaves privadas recebem proteção antes do armazenamento. O projeto reúne modelagem de dados, autenticação, proteção de chaves e verificação criptográfica em uma aplicação web funcional. Os certificados incorporados são autoassinados e não representam certificação por uma autoridade externa.

## Tecnologias utilizadas

[![Python, JavaScript, HTML, CSS e PostgreSQL](https://skillicons.dev/icons?i=py,js,html,css,postgres)](https://skillicons.dev)

## O que é possível fazer

| Fluxo | Descrição |
| --- | --- |
| **Cadastro** | Cria uma conta com senha protegida e um par de chaves RSA-3072. A chave privada é cifrada antes de ser armazenada. O acesso à interface usa uma sessão no servidor. |
| **Assinatura** | Envia um PDF, confirma a senha, acrescenta um carimbo visual e incorpora uma assinatura RSA-PSS/CMS. O PDF assinado fica disponível para download. |
| **Assinar depois** | Guarda um PDF pendente para assinatura posterior na página Perfil. |
| **Validação** | Recebe um PDF assinado e procura automaticamente seu registro pela assinatura incorporada. Confere a assinatura, o conteúdo e a chave pública vinculada ao registro no banco. Não é necessário informar um ID. |
| **Consulta** | Mostra os PDFs da conta, seus estados e as opções de assinar, baixar ou verificar. |
| **Detalhes** | Apresenta hashes, etapas da verificação, `/ByteRange` e dados da assinatura, com opção de exportar um relatório. |

## Requisitos

- Python 3.11 ou superior;
- PostgreSQL em execução, com um usuário capaz de criar o banco da aplicação, se ele ainda não existir, e criar tabelas e índices.

## Configurar e executar

Execute os comandos a partir da raiz do repositório.

1. Na primeira instalação, copie os modelos sem sobrescrever arquivos já configurados:

   ```bash
   cp -n backend/config/database.ini.example backend/config/database.ini
   cp -n backend/.env.example backend/.env
   ```

2. Preencha `backend/config/database.ini` com as credenciais do PostgreSQL. Em `backend/.env`, substitua o valor de `DIGITAL_SIGNATURE_MASTER_KEY` por uma chave aleatória de 32 bytes codificada em Base64. Para gerar uma chave:

   ```bash
   python3 -c 'import base64, secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())'
   ```

   Guarde essa chave: substituí-la depois de cadastrar usuários impede a recuperação das chaves privadas já armazenadas. Proteja o arquivo que a contém:

   ```bash
   chmod 600 backend/.env
   ```

3. Crie o ambiente virtual e instale as dependências:

   ```bash
   python3 -m venv backend/.venv
   backend/.venv/bin/python -m pip install -e backend
   ```

4. Inicie o servidor web:

   ```bash
   backend/.venv/bin/python -m src
   ```

5. Abra [http://localhost:8765/](http://localhost:8765/) no navegador.

O servidor inicializa o banco e aplica o esquema ao iniciar. O comando acima serve apenas para iniciar a aplicação; cadastro, assinatura, consulta e validação são realizados pela interface web.

## Organização do projeto

| Caminho | Finalidade |
| --- | --- |
| [`front/`](front/) | Páginas, componentes e estilos da interface. |
| [`backend/src/web/`](backend/src/web/) | Servidor HTTP, sessões, rotas da API e diagnósticos. |
| [`backend/src/auth/`](backend/src/auth/) | Cadastro, autenticação e autorização para assinar. |
| [`backend/src/signatures/`](backend/src/signatures/) | Assinatura incorporada e verificação criptográfica. |
| [`backend/src/documents/`](backend/src/documents/) | Armazenamento dos PDFs e carimbo visual. |
| [`backend/src/database/`](backend/src/database/) | Inicialização e esquema PostgreSQL. |

O servidor aceita PDFs de até 25 MB e escuta apenas em `127.0.0.1`. O certificado X.509 incorporado ao PDF é autoassinado; a aplicação não estabelece confiança pública por uma autoridade certificadora. O horário vem do PostgreSQL e não é um carimbo de tempo certificado.

Mais detalhes estão em [`backend/README.md`](backend/README.md) e [`front/README.md`](front/README.md).

## Autores

Esse projeto foi desenvolvido por [Davi de Lacerda Teixeira](https://github.com/DavideLacerdaT) e [João Victor Fernandes da Silveira](https://github.com/oiotave).

## Capturas da interface

As capturas abaixo usam uma conta ilustrativa. Nenhum dado real foi usado nas imagens.

### Início

Atalhos para assinar um documento ou validar uma assinatura.

![Tela inicial do Assinador Digital](docs/images/inicio.png)

### Entrar ou cadastrar

A mesma tela permite acessar uma conta existente ou criar uma nova.

![Tela de entrada com opções Entrar e Cadastrar](docs/images/login.png)

### Assinar documento

Selecione um PDF para assinar imediatamente ou enviá-lo para assinar depois. A senha é solicitada novamente em cada assinatura.

![Tela de assinatura de documentos](docs/images/assinar.png)

### Validar assinatura

Envie o PDF assinado para conferir sua autenticidade. A Visão técnica apresenta os dados da operação após a validação.

![Tela de validação de assinatura](docs/images/validar.png)
