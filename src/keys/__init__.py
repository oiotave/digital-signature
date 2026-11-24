"""Proteção e persistência de chaves privadas no módulo storage (RF02).

A geração automática do par RSA-3072 ocorre durante o cadastro (RF01), no
módulo auth.registration. Importar este pacote não carrega a chave mestra.
"""

