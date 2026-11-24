"""
Preparação do PDF e carimbo visual de página final.

stamp.py acrescenta uma página de carimbo para não cobrir o conteúdo recebido.
A operação usa uma revisão incremental: preserva os bytes originais no início
do arquivo e anexa a página. Depois, signatures.embedded incorpora a assinatura
CMS em outra revisão incremental.

O esquema atual guarda apenas o hash do documento; a persistência dos PDFs
ainda exige uma decisão de armazenamento.
"""

