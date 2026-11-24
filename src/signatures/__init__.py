"""Assinatura de PDFs carimbados em signing.py (RF03 e RF10).

O módulo signing chama auth.authentication.authorize_signing em cada pedido e
usa RSA-PSS com SHA-256. A verificação da assinatura pertence ao RF04 futuro.
Importar este pacote não produz nenhuma assinatura.
"""

