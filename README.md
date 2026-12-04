# Assinatura digital de documentos

O projeto está separado em duas pastas:

- [backend](./backend/README.md): aplicação Python, esquema PostgreSQL, configuração e CLI de assinatura digital.
- [front](./front/README.md): interface web modular, ainda sem integração com o backend.

Para preparar a aplicação Python, entre em `backend/` e siga o README dessa pasta. Para visualizar a interface a partir da raiz do repositório, execute:

```bash
python3 -m http.server 8765 --directory front
```

Depois abra `http://localhost:8765/`. A interface usa dados de demonstração e não envia PDFs ao backend.
