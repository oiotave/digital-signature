# Interface Assinador Digital

Reprodução independente da interface publicada em [Lovable](https://signa-easy-document-vault.lovable.app/). A pasta `front` contém apenas HTML, CSS e JavaScript modular; não importa módulos Python, não faz requisições ao PostgreSQL e não possui etapa de build.

## Executar

Na raiz do projeto:

```bash
python3 -m http.server 8765 --directory front
```

Abra `http://localhost:8765/`. As rotas usam `#/inicio`, `#/assinar`, `#/validar` e `#/perfil` para funcionarem nesse servidor estático, inclusive após recarregar a página. A rota antiga `#/documentos` redireciona para `#/perfil`.

Se a página já estava aberta antes de uma alteração no código, recarregue-a com **Ctrl+Shift+R**. O servidor estático não atualiza automaticamente uma aba aberta.

## Organização

- `index.html`: documento HTML e carregamento dos módulos.
- `src/app.js`: navegação e estado temporário da demonstração.
- `src/pages/`: telas de entrada, início, assinatura, validação e perfil; a lista de documentos fica no perfil.
- `src/components/`: layout, ícones, seletor de PDF, painel de visão técnica e utilitários.
- `src/styles/`: paleta, regras comuns, layout e estilos das páginas.

O cadastro e a entrada aceitam dados de demonstração; apenas nome e e-mail ficam em `sessionStorage` durante a aba. A senha não é armazenada. Os formulários de assinatura e validação reproduzem a interação visual e mostram um aviso de prévia: nenhum PDF é assinado, validado ou enviado. A lista de documentos permanece vazia até a futura integração. A interface usa a fonte sem serifa do sistema e centraliza horizontalmente o conteúdo das páginas.

O painel **Visão técnica** nas páginas Assinar e Validar contém apenas valores ilustrativos. Em Validar, permite alternar entre um PDF original, um com conteúdo alterado e outro com dados anexados após a assinatura. Mostra a comparação visual dos resumos, a cobertura do PDF e uma representação textual de exemplo da assinatura incorporada. O botão de download gera um `.txt` identificado como exemplo; não extrai dados do arquivo escolhido.
