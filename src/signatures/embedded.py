"""Incorpora uma assinatura CMS ao PDF em uma revisão incremental.

O par RSA do usuário já existe no banco. Como o esquema atual não guarda um
certificado X.509, emitimos um certificado autoassinado para essa mesma chave
durante a operação. Ele permite que leitores de PDF encontrem a chave pública
e validem a integridade, mas não prova a identidade por uma autoridade externa.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from io import BytesIO
import secrets

from asn1crypto import keys, x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.misc import PdfError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import signers
from pyhanko.sign.general import SigningError
from pyhanko_certvalidator.registry import SimpleCertificateStore


@dataclass(frozen=True)
class EmbeddedSignature:
    """PDF final e valores extraídos da assinatura realmente incorporada."""

    pdf_data: bytes
    document_hash: bytes
    signature: bytes


def _make_signer(private_key: rsa.RSAPrivateKey, user_name: str) -> signers.SimpleSigner:
    """Adapta a chave RSA existente para o assinador CMS do pyHanko.

    O certificado é autoassinado e serve como embalagem da chave pública no
    CMS. A identidade confiável continua sendo a associação usuário/chave no
    PostgreSQL; um validador externo verá a cadeia como não confiável.
    """
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, user_name)])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(secrets.randbits(159) or 1)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key, hashes.SHA256())
    )

    # pyHanko aceita estruturas ASN.1 da chave e do certificado. A conversão
    # fica toda em memória, sem gravar o PEM decifrado em arquivo temporário.
    private_der = private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return signers.SimpleSigner(
        signing_cert=asn1_x509.Certificate.load(certificate.public_bytes(serialization.Encoding.DER)),
        signing_key=keys.PrivateKeyInfo.load(private_der),
        cert_registry=SimpleCertificateStore(),
        prefer_pss=True,
    )


def embed_pdf_signature(
    stamped_pdf: bytes, *, private_key: rsa.RSAPrivateKey, user_name: str
) -> EmbeddedSignature:
    """Assina o PDF carimbado por append, com RSA-PSS e SHA-256.

    O /ByteRange cobre o PDF final inteiro, exceto o espaço reservado ao CMS
    em /Contents. Por essa autorreferência, o hash salvo no banco é o digest
    do /ByteRange, e não SHA-256 de todos os bytes do arquivo final.
    """
    signer = _make_signer(private_key, user_name)
    try:
        writer = IncrementalPdfFileWriter(BytesIO(stamped_pdf), strict=True)
        metadata = signers.PdfSignatureMetadata(
            field_name="AssinaturaDigital1",
            md_algorithm="sha256",
            name=user_name,
        )
        # O campo invisível é criado pelo pyHanko e seu valor CMS é acrescentado
        # ao fim da revisão anterior. A página de carimbo já faz parte dos bytes
        # assinados; nenhuma edição do documento ocorre depois desta chamada.
        output = signers.PdfSigner(metadata, signer=signer).sign_pdf(writer)
        signed_pdf = output.getvalue()
        embedded = PdfFileReader(BytesIO(signed_pdf), strict=True).embedded_regular_signatures
    except (PdfError, SigningError) as exc:
        # Problemas estruturais do PDF ou restrições de assinatura chegam ao
        # chamador como erro de documento, sem despejar detalhes de ASN.1 ou
        # do material criptográfico no terminal.
        raise ValueError("Não foi possível incorporar a assinatura ao PDF") from exc
    if len(embedded) != 1:
        raise ValueError("O PDF final não contém exatamente uma assinatura incorporada")

    # Esses valores vêm do CMS produzido e do ByteRange efetivo do PDF. Não
    # geramos uma segunda assinatura destacada com bytes potencialmente
    # diferentes dos que o leitor de PDF encontrará.
    pdf_signature = embedded[0]
    signer_infos = pdf_signature.signed_data["signer_infos"]
    if len(signer_infos) != 1:
        raise ValueError("O CMS do PDF não contém exatamente um signatário")
    return EmbeddedSignature(
        pdf_data=signed_pdf,
        document_hash=pdf_signature.compute_digest("sha256"),
        signature=signer_infos[0]["signature"].native,
    )
