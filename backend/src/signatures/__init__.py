"""
Assinatura CMS incorporada a PDFs carimbados.

signing.py autentica cada solicitação por auth.authentication.authorize_signing,
manda carimbar o PDF e registra no PostgreSQL uma cópia da assinatura e o hash
dos bytes cobertos pelo /ByteRange. A assinatura verificável fica no PDF.

embedded.py incorpora o CMS por revisão incremental com RSA-PSS/SHA-256. O
certificado X.509 é autoassinado com a chave já cadastrada, pois o esquema não
armazena certificado emitido por autoridade externa. Leitores conseguem obter
a chave pública e verificar a integridade, mas esse certificado sozinho não
estabelece confiança pública na identidade.

metadata.py consulta os vínculos RF08/RF09: usuário responsável, chave pública
utilizada e data/hora registrada no PostgreSQL. Esses metadados não validam o
conteúdo criptográfico de um PDF recebido.

verification.py implementa o RF04: confere o CMS, o conteúdo coberto pelo
/ByteRange, a ausência de alterações posteriores e a correspondência entre
certificado incorporado, assinatura e registro do banco.

Importar este pacote não assina arquivos nem consulta o banco.
"""
