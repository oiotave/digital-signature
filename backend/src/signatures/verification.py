import argparse
from dataclasses import dataclass
from datetime import datetime
from hmac import compare_digest
from io import BytesIO
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from psycopg import Connection
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.sign.validation.status import SignatureCoverageLevel
from pyhanko_certvalidator.context import ValidationContext

from src.database.init_db import load_settings


@dataclass(frozen=True)
class VerificationResult:
    """Resultado do RF04, incluindo a identidade associada no banco.

    valid só é True quando o CMS, a cobertura do PDF e o registro da
    assinatura concordam. O horário é o registrado pelo PostgreSQL, não um
    carimbo de tempo certificado por uma autoridade externa.
    """

    valid: bool
    reason: str
    signature_id: int
    user_id: int | None = None
    user_name: str | None = None
    key_id: int | None = None
    created_at: datetime | None = None


def verify_document(
    connection: Connection, *, pdf_data: bytes, signature_id: int
) -> VerificationResult:
    """Valida uma assinatura incorporada e seu vínculo ao registro indicado.

    Args:
        connection: Conexão aberta com o PostgreSQL da aplicação.
        pdf_data: Bytes do PDF recebido, sem modificações prévias.
        signature_id: ID informado ao entregar o documento assinado.

    Returns:
        Resultado inválido com motivo para PDF alterado, assinatura ausente,
        CMS incorreto, chave divergente ou registro inexistente. Falhas de
        consulta ao banco são propagadas ao chamador.

    A aplicação aceita uma única assinatura no PDF e não permite revisões
    posteriores à assinatura. Um certificado autoassinado não estabelece
    confiança externa; a chave pública cadastrada é a referência de autoria.
    """
    if isinstance(signature_id, bool) or not isinstance(signature_id, int) or signature_id <= 0:
        raise ValueError("signature_id deve ser um inteiro positivo")

    # A consulta associa a linha assinada ao dono e à chave usada. A FK
    # composta do esquema impede que key_id pertença a outro usuário.
    row = connection.execute(
        """SELECT s.user_id, u.name, s.key_id, k.public_key,
                  s.document_hash, s.signature, s.created_at
           FROM signatures AS s
           JOIN users AS u ON u.id = s.user_id
           JOIN user_keys AS k ON k.id = s.key_id AND k.user_id = s.user_id
           WHERE s.id = %s""",
        (signature_id,),
    ).fetchone()
    if row is None:
        return VerificationResult(False, "Assinatura não encontrada no banco", signature_id)

    user_id, user_name, key_id, public_key_pem, stored_hash, stored_signature, created_at = row

    def invalid(reason: str) -> VerificationResult:
        """Mantém os metadados do registro ao relatar uma falha de validação."""
        return VerificationResult(False, reason, signature_id, user_id, user_name, key_id, created_at)

    if not pdf_data:
        return invalid("PDF vazio ou ausente")

    try:
        # A interpretação do PDF e do CMS recebe bytes potencialmente hostis.
        # Apenas esta etapa é isolada: erros SQL continuam visíveis ao chamador.
        reader = PdfFileReader(BytesIO(pdf_data), strict=True)
        signatures = reader.embedded_signatures
        if len(signatures) != 1 or len(reader.embedded_regular_signatures) != 1:
            return invalid("O PDF deve conter exatamente uma assinatura incorporada")
        embedded = reader.embedded_regular_signatures[0]
        signer_infos = embedded.signed_data["signer_infos"]
        if len(signer_infos) != 1:
            return invalid("O CMS deve conter exatamente um signatário")
        signer_info = signer_infos[0]

        # RNF02/RNF06: o fluxo emite apenas SHA-256 com RSA-PSS. Verificar o
        # algoritmo impede aceitar por acidente um formato diferente do que
        # o sistema produziu, mesmo se outra biblioteca o reconhecer.
        if (
            signer_info["digest_algorithm"]["algorithm"].native != "sha256"
            or signer_info["signature_algorithm"]["algorithm"].native != "rsassa_pss"
        ):
            return invalid("Algoritmo de assinatura incompatível")

        registered_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
        certificate_key = serialization.load_der_public_key(embedded.signer_cert.public_key.dump())
        if (
            not isinstance(registered_key, rsa.RSAPublicKey)
            or not isinstance(certificate_key, rsa.RSAPublicKey)
            or registered_key.public_numbers() != certificate_key.public_numbers()
        ):
            return invalid("Certificado do PDF não corresponde à chave cadastrada")

        if not compare_digest(embedded.compute_digest("sha256"), bytes(stored_hash)):
            return invalid("Conteúdo do PDF foi alterado após a assinatura")
        if not compare_digest(signer_info["signature"].native, bytes(stored_signature)):
            return invalid("Assinatura do PDF difere do registro no banco")

        # Confiar neste certificado dentro da chamada só é permitido após
        # comparar sua chave com a cadastrada. Isso não transforma o
        # certificado autoassinado em uma identidade pública certificada.
        context = ValidationContext(trust_roots=[embedded.signer_cert], allow_fetching=False)
        status = validate_pdf_signature(embedded, signer_validation_context=context)
        if not status.intact or not status.valid:
            return invalid("Assinatura criptográfica inválida ou conteúdo alterado")
        if status.coverage != SignatureCoverageLevel.ENTIRE_FILE:
            return invalid("O PDF recebeu alterações após a assinatura")
        if status.docmdp_ok is False:
            return invalid("O PDF viola a política de modificações da assinatura")
    except Exception:
        # Arquivos recebidos podem ter estruturas PDF/ASN.1 quebradas. Uma
        # falha de parsing ou validação nunca é tratada como assinatura válida.
        return invalid("PDF ou assinatura incorporada inválidos")

    return VerificationResult(True, "Assinatura válida e documento íntegro", signature_id,
                              user_id, user_name, key_id, created_at)


def main() -> None:
    """Confere pelo terminal um PDF e o ID de sua assinatura no banco."""
    parser = argparse.ArgumentParser(description="Valida uma assinatura PDF registrada")
    parser.add_argument("--input", required=True, type=Path, help="PDF assinado recebido")
    parser.add_argument("--signature-id", required=True, type=int, help="ID da assinatura no banco")
    args = parser.parse_args()

    try:
        settings = load_settings()
        pdf_data = args.input.read_bytes()
        with psycopg.connect(
            host=settings["host"], port=settings["port"], user=settings["user"],
            password=settings["password"], dbname=settings["database"]
        ) as connection:
            result = verify_document(connection, pdf_data=pdf_data, signature_id=args.signature_id)
    except (ValueError, OSError) as exc:
        parser.exit(1, f"Não foi possível validar o documento: {exc}\n")
    except psycopg.Error:
        parser.exit(1, "Falha ao consultar o PostgreSQL.\n")

    if not result.valid:
        parser.exit(1, f"Assinatura inválida: {result.reason}.\n")
    print(f"{result.reason}. Autor: {result.user_name}; assinatura {result.signature_id}; "
          f"registrada em {result.created_at.isoformat()}.")


if __name__ == "__main__":
    main()
