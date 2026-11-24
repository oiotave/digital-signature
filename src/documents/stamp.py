"""Acrescenta o carimbo visual exigido pelo RF10 ao final de um PDF.

O carimbo é uma página nova para não cobrir texto ou imagens da última página
do documento recebido. Ele é escrito em uma revisão incremental: os bytes
originais permanecem no início do arquivo, e a página entra por append. O
CMS criptográfico do RF03 será incorporado em uma segunda revisão incremental.
"""

from html import escape
from io import BytesIO
from pathlib import Path

import reportlab
from pypdf import PdfReader, PdfWriter
from pypdf.errors import PdfReadError
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph


# A fonte TrueType acompanha o ReportLab e cobre os caracteres latinos usados
# em nomes portugueses. Incorporá-la no PDF evita depender da fonte do leitor.
_FONT_NAME = "DigitalSignatureVera"
_FONT_PATH = Path(reportlab.__file__).resolve().parent / "fonts" / "Vera.ttf"
# A página final usa A4, independentemente do tamanho das páginas recebidas.
_PAGE_WIDTH, _PAGE_HEIGHT = A4
_MARGIN = 54
_PADDING = 24


def _register_stamp_font() -> TTFont:
    """Registra a fonte usada no carimbo e devolve sua descrição de glifos."""
    # O registro global do ReportLab é reutilizado em chamadas posteriores.
    if _FONT_NAME not in pdfmetrics.getRegisteredFontNames():
        pdfmetrics.registerFont(TTFont(_FONT_NAME, str(_FONT_PATH)))
    return pdfmetrics.getFont(_FONT_NAME)


def _make_stamp_page(user_name: str) -> bytes:
    """Gera uma página PDF com o texto literal exigido no RF10.

    Args:
        user_name: Nome do usuário autenticado, obtido do banco de dados.

    Returns:
        Bytes de um PDF de uma página contendo o carimbo visual.

    Raises:
        ValueError: Para nome vazio, caracteres sem glifo na fonte disponível
            ou texto longo demais para caber na página final.
    """
    # O texto é criado a partir do nome cadastrado, nunca de uma string
    # fornecida diretamente no pedido de assinatura.
    if not user_name or not user_name.strip():
        raise ValueError("O usuário precisa ter um nome para o carimbo")
    stamp_text = f"Documento assinado digitalmente por {user_name}"

    # A fonte embutida deve representar todos os caracteres do carimbo. Falhar
    # é preferível a gerar um PDF que omita silenciosamente parte do nome.
    stamp_font = _register_stamp_font()
    unsupported = [character for character in stamp_text if ord(character) not in stamp_font.face.charToGlyph]
    if unsupported:
        raise ValueError("O nome contém caracteres não suportados pela fonte do carimbo")

    # Paragraph interpreta marcação; escape() transforma o nome em texto
    # literal, impedindo que <, > ou & alterem a aparência do documento.
    style = ParagraphStyle(
        "CarimboAssinatura",
        fontName=_FONT_NAME,
        fontSize=13,
        leading=19,
        alignment=TA_CENTER,
        textColor=colors.HexColor("#17324D"),
    )
    paragraph = Paragraph(escape(stamp_text), style)
    panel_width = _PAGE_WIDTH - 2 * _MARGIN
    text_width = panel_width - 2 * _PADDING
    _, text_height = paragraph.wrap(text_width, _PAGE_HEIGHT)
    panel_height = text_height + 2 * _PADDING
    if panel_height > _PAGE_HEIGHT - 2 * _MARGIN:
        raise ValueError("O nome é longo demais para caber no carimbo")

    # O painel centralizado destaca o carimbo sem se sobrepor ao PDF original.
    panel_x = _MARGIN
    panel_y = (_PAGE_HEIGHT - panel_height) / 2
    stream = BytesIO()
    page = canvas.Canvas(stream, pagesize=A4)
    page.setTitle("Carimbo de assinatura digital")
    page.setStrokeColor(colors.HexColor("#527A99"))
    page.setLineWidth(1)
    page.roundRect(panel_x, panel_y, panel_width, panel_height, 10, stroke=1, fill=0)
    paragraph.drawOn(page, panel_x + _PADDING, panel_y + _PADDING)
    page.showPage()
    page.save()
    return stream.getvalue()


def append_signature_stamp(pdf_data: bytes, *, user_name: str) -> bytes:
    """Devolve o PDF recebido com uma página final de carimbo visual.

    Args:
        pdf_data: Conteúdo binário do PDF submetido pelo usuário.
        user_name: Nome do autor confirmado na tabela users.

    Returns:
        PDF completo, já carimbado, pronto para hash e assinatura.

    Raises:
        ValueError: Para PDF vazio, corrompido, criptografado ou sem páginas;
            também para nome que não possa ser representado no carimbo.
    """
    if not pdf_data:
        raise ValueError("Informe um PDF para assinatura")

    # strict=True recusa estruturas PDF inválidas em vez de corrigi-las sem
    # aviso. PDFs protegidos por senha não podem ser processados neste fluxo.
    try:
        reader = PdfReader(BytesIO(pdf_data), strict=True)
        if reader.is_encrypted:
            raise ValueError("PDF criptografado não é aceito para assinatura")
        if not reader.pages:
            raise ValueError("O PDF precisa conter pelo menos uma página")
        # Este fluxo produz uma única assinatura por PDF. O carimbo acrescenta
        # uma página e poderia alterar a interpretação de assinaturas prévias;
        # coassinatura e análise de revisões anteriores ainda não existem.
        fields = reader.get_fields() or {}
        if any(field.get("/FT") == "/Sig" for field in fields.values()):
            raise ValueError("PDF com assinatura incorporada não é aceito")
    except PdfReadError as exc:
        raise ValueError("PDF inválido ou corrompido") from exc

    stamp_page = PdfReader(BytesIO(_make_stamp_page(user_name)), strict=True).pages[0]
    # Em modo incremental, pypdf copia exatamente os bytes de entrada e anexa
    # apenas os objetos novos/alterados necessários à página do carimbo.
    writer = PdfWriter(fileobj=BytesIO(pdf_data), incremental=True, strict=True)
    writer.add_page(stamp_page)
    output = BytesIO()
    writer.write(output)
    return output.getvalue()
