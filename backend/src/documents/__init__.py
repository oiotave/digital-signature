"""
Preparação do PDF e carimbo visual de página final.

stamp.py acrescenta uma página de carimbo para não cobrir o conteúdo recebido.
A operação usa uma revisão incremental: preserva os bytes originais no início
do arquivo e anexa a página. Depois, signatures.embedded incorpora a assinatura
CMS em outra revisão incremental.

storage.py guarda o original e a versão assinada no PostgreSQL, lista as
submissões do usuário autenticado e calcula seus estados (RF05). Também
recupera o PDF assinado para verificação com o RF04 (RF06).
"""

