"""
Assinatura CMS incorporada a PDFs carimbados.

signing.py autentica cada solicitação por auth.authentication.authorize_signing,
manda carimbar o PDF e registra no PostgreSQL uma cópia da assinatura e o hash
dos bytes cobertos pelo /ByteRange. A assinatura verificável fica no PDF.

embedded.py incorpora o CMS por revisão incremental com RSA-PSS/SHA-256. O
certificado X.509 é autoassinado com a chave já cadastrada, pois o esquema não
armazena certificado emitido por autoridade externa. Leitores conseguem obter
a chave pública e verificar a integridade, mas esse certificado sozinho não
estabelece confiança na identidade. A validação de PDFs recebidos continua pendente.

Importar este pacote não assina arquivos nem consulta o banco.
"""