# Interface Selo

Reprodução independente da interface publicada em [Lovable](https://signa-easy-document-vault.lovable.app/). A pasta `front` contém apenas HTML, CSS e JavaScript modular; não importa módulos Python, não faz requisições ao PostgreSQL e não possui etapa de build.

## Executar

Na raiz do projeto:

```bash
python3 -m http.server 8765 --directory front
```

Abra `http://localhost:8765/`. As rotas usam `#/inicio`, `#/assinar`, `#/validar`, `#/perfil` e `#/documentos` para funcionarem nesse servidor estático, inclusive após recarregar a página.

## Organização

- `index.html`: documento HTML e carregamento dos módulos.
- `src/app.js`: navegação e estado temporário da demonstração.
- `src/pages/`: telas de entrada, início, assinatura, validação, perfil e documentos.
- `src/components/`: layout, ícones, seletor de PDF e utilitários.
- `src/styles/`: paleta, regras comuns, layout e estilos das páginas.

O cadastro e a entrada aceitam dados de demonstração; apenas nome e e-mail ficam em `sessionStorage` durante a aba. A senha não é armazenada. Os formulários de assinatura e validação reproduzem a interação visual e mostram um aviso de prévia: nenhum PDF é assinado, validado ou enviado. A lista de documentos permanece vazia até a futura integração. As fontes Fraunces e Inter são carregadas do Google Fonts, com fontes locais de reserva.
