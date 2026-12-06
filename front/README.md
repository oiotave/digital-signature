# Interface do Assinador Digital

Interface em HTML, CSS e JavaScript modular, sem build. O servidor Python em `../backend/src/web/server.py` entrega estes arquivos e a API no mesmo endereço.

## Abrir

Na raiz do repositório, após configurar PostgreSQL e chave mestra:

```bash
backend/.venv/bin/python -m src
```

Abra `http://localhost:8765/`. Não use `python3 -m http.server --directory front`: ele não possui as rotas `/api/`, portanto cadastro, assinatura e validação não funcionarão. Se havia uma aba antiga aberta, recarregue com **Ctrl+Shift+R**.

## Páginas

- **Entrar/Cadastrar:** chamadas reais ao backend; a senha não é persistida no navegador.
- **Início:** navegação para assinatura e validação.
- **Assinar:** envia o PDF ao backend, pede senha por assinatura e oferece o PDF final para download. Também permite guardar uma submissão pendente.
- **Validar:** envia somente o PDF assinado; o backend localiza o registro automaticamente pela assinatura incorporada e faz a verificação criptográfica.
- **Perfil:** mostra nome, e-mail e documentos do PostgreSQL; permite assinar pendências, baixar PDFs e verificar assinaturas armazenadas.
- **Visão técnica:** painel nas telas de assinatura, validação e verificação do Perfil. Apresenta hash registrado e recalculado, diferenças entre eles, etapas de verificação, `/ByteRange`, impressão digital da chave pública e assinatura em Base64. O relatório `.txt` contém esses dados reais.

As rotas do navegador são `#/inicio`, `#/assinar`, `#/validar` e `#/perfil`. A rota antiga `#/documentos` redireciona para `#/perfil`.

## Organização

- `index.html`: documento principal.
- `src/app.js`: rotas, sessão obtida do backend e estado da página.
- `src/pages/`: páginas da aplicação.
- `src/components/api.js`: chamadas HTTP e download autenticado.
- `src/components/technical-view.js`: apresentação dos diagnósticos reais.
- `src/components/`: layout, diálogo de senha, avisos, seletor de PDF e utilitários.
- `src/styles/`: paleta, regras comuns, layout e estilos das páginas.
