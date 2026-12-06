"""Dados explicativos extraídos de assinaturas reais, sem expor chaves privadas."""

import base64
import hashlib
from hmac import compare_digest
from io import BytesIO

from cryptography.hazmat.primitives import serialization
from psycopg import Connection
from pyhanko.pdf_utils.reader import PdfFileReader

from src.signatures.signing import SignedDocument
from src.signatures.verification import VerificationResult


def _key_fingerprint(public_key_pem: str) -> str:
    """Resume a chave pública registrada em vez de divulgar material privado."""
    key = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
    der = key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest().upper()


def _pdf_signature_details(pdf_data: bytes) -> dict[str, object]:
    """Lê apenas informações incorporadas que a própria validação já usa."""
    reader = PdfFileReader(BytesIO(pdf_data), strict=True)
    embedded = reader.embedded_regular_signatures
    if len(embedded) != 1:
        return {}
    signature = embedded[0]
    signer_infos = signature.signed_data["signer_infos"]
    if len(signer_infos) != 1:
        return {}
    return {
        "byte_range": [int(value) for value in signature.byte_range],
        "recalculated_hash": signature.compute_digest("sha256").hex(),
        "embedded_signature_matches": signer_infos[0]["signature"].native,
    }


def _public_details(connection: Connection, signature_id: int) -> dict[str, object]:
    """Obtém somente hash, assinatura pública e chave pública do registro."""
    row = connection.execute(
        """SELECT s.document_hash, s.signature, k.public_key
           FROM signatures AS s
           JOIN user_keys AS k ON k.id = s.key_id AND k.user_id = s.user_id
           WHERE s.id = %s""",
        (signature_id,),
    ).fetchone()
    if row is None:
        return {}
    recorded_hash, signature, public_key = row
    signature_bytes = bytes(signature)
    return {
        "recorded_hash": bytes(recorded_hash).hex(),
        # Os bytes são a assinatura RSA-PSS dentro do CMS, não o CMS inteiro.
        "signature_base64": base64.b64encode(signature_bytes).decode("ascii"),
        "key_fingerprint": _key_fingerprint(public_key),
        "stored_signature": signature_bytes,
    }


def _step(label: str, state: str, detail: str) -> dict[str, str]:
    return {"label": label, "state": state, "detail": detail}


def signing_details(connection: Connection, signed: SignedDocument) -> dict[str, object]:
    """Monta o painel da assinatura a partir do resultado persistido e do PDF final."""
    public = _public_details(connection, signed.signature_id)
    pdf = _pdf_signature_details(signed.pdf_data)
    return {
        "reason": "PDF assinado e armazenado",
        "valid": True,
        "recorded_hash": signed.document_hash.hex(),
        "recalculated_hash": pdf.get("recalculated_hash"),
        "signature_base64": public.get("signature_base64"),
        "key_fingerprint": public.get("key_fingerprint"),
        "byte_range": pdf.get("byte_range"),
        "coverage": "O /ByteRange termina no fim do PDF assinado",
        "checks": [
            _step("Resumo SHA-256", "passed", "Calculado sobre os bytes assinados"),
            _step("Assinatura RSA-PSS", "passed", "Incorporada ao CMS do PDF"),
            _step("Registro", "passed", "Hash e assinatura salvos no PostgreSQL"),
        ],
    }


def unmatched_signature_details(*, pdf_data: bytes, reason: str) -> dict[str, object]:
    """Mostra apenas dados extraíveis do PDF sem atribuir autoria inexistente.

    Não há hash original confiável para comparar quando a assinatura não foi
    localizada no banco. A chave do certificado autoassinado recebido também
    não é apresentada como se fosse uma chave pública cadastrada.
    """
    try:
        pdf = _pdf_signature_details(pdf_data)
    except Exception:
        pdf = {}
    found_in_pdf = bool(pdf)
    return {
        "valid": False,
        "reason": reason,
        "recorded_hash": None,
        "recalculated_hash": pdf.get("recalculated_hash"),
        "signature_base64": None,
        "key_fingerprint": None,
        "byte_range": pdf.get("byte_range"),
        "coverage": "Não avaliada",
        "checks": [
            _step("PDF e assinatura CMS", "passed" if found_in_pdf else "failed",
                  "Encontrados" if found_in_pdf else "Não foi possível ler uma assinatura única"),
            _step("Registro no PostgreSQL", "failed" if found_in_pdf else "skipped",
                  reason if found_in_pdf else "Não consultado"),
            _step("Assinatura RSA-PSS", "skipped", "Não avaliada sem registro correspondente"),
            _step("Cobertura do arquivo", "skipped", "Não avaliada"),
        ],
    }


def verification_details(
    connection: Connection, *, pdf_data: bytes, result: VerificationResult,
) -> dict[str, object]:
    """Explica um resultado do RF04 sem substituir sua decisão criptográfica.

    O verificador principal continua sendo a única fonte da validade. Um PDF
    corrompido pode impedir a extração do hash; nesse caso não inventamos um
    valor nem marcamos como executadas etapas posteriores.
    """
    public = _public_details(connection, result.signature_id)
    try:
        pdf = _pdf_signature_details(pdf_data)
    except Exception:
        # A validação já retorna um resultado inválido para entrada hostil.
        pdf = {}

    recorded = public.get("recorded_hash")
    recalculated = pdf.get("recalculated_hash")
    digest_matches = bool(recorded and recalculated and compare_digest(recorded, recalculated))
    embedded_signature = pdf.get("embedded_signature_matches")
    stored_signature = public.get("stored_signature")
    signature_matches = (
        isinstance(embedded_signature, bytes)
        and isinstance(stored_signature, bytes)
        and compare_digest(embedded_signature, stored_signature)
    )

    if not pdf or result.reason in {
        "O PDF deve conter exatamente uma assinatura incorporada",
        "O CMS deve conter exatamente um signatário",
    }:
        checks = [
            _step("PDF e assinatura CMS", "failed", "Não foi possível ler uma assinatura única"),
            _step("Resumo SHA-256", "skipped", "Não calculado"),
            _step("Assinatura RSA-PSS", "skipped", "Não avaliada"),
            _step("Cobertura do arquivo", "skipped", "Não avaliada"),
        ]
    elif not public:
        checks = [
            _step("PDF e assinatura CMS", "passed", "Encontrados"),
            _step("Registro no PostgreSQL", "failed", "ID da assinatura não encontrado"),
        ]
    elif result.reason == "Algoritmo de assinatura incompatível":
        checks = [
            _step("PDF e assinatura CMS", "passed", "Encontrados"),
            _step("Algoritmos", "failed", "Esperados SHA-256 e RSA-PSS"),
            _step("Demais verificações", "skipped", "Não avaliadas"),
        ]
    elif result.reason == "Certificado do PDF não corresponde à chave cadastrada":
        checks = [
            _step("PDF e assinatura CMS", "passed", "Encontrados"),
            _step("Chave pública", "failed", "Diferente da chave cadastrada"),
            _step("Demais verificações", "skipped", "Não avaliadas"),
        ]
    elif not digest_matches:
        checks = [
            _step("PDF e assinatura CMS", "passed", "Encontrados"),
            _step("Resumo SHA-256", "failed", "Divergente do registro"),
            _step("Assinatura RSA-PSS", "skipped", "Não avaliada"),
            _step("Cobertura do arquivo", "skipped", "Não avaliada"),
        ]
    elif not signature_matches:
        checks = [
            _step("Resumo SHA-256", "passed", "Coincide"),
            _step("Assinatura incorporada", "failed", "Diferente do registro"),
            _step("Cobertura do arquivo", "skipped", "Não avaliada"),
        ]
    else:
        # Chegar ao erro de cobertura ou de política no RF04 prova que a
        # verificação RSA-PSS já foi executada e passou.
        crypto_passed = result.valid or result.reason in {
            "O PDF recebeu alterações após a assinatura",
            "O PDF viola a política de modificações da assinatura",
        }
        coverage_passed = result.valid or result.reason == "O PDF viola a política de modificações da assinatura"
        checks = [
            _step("PDF e assinatura CMS", "passed", "Encontrados"),
            _step("Resumo SHA-256", "passed", "Coincide"),
            _step("Assinatura RSA-PSS", "passed" if crypto_passed else "failed",
                  "Válida" if crypto_passed else "Inválida ou não confirmada"),
            _step("Cobertura do arquivo", "passed" if coverage_passed else "failed" if crypto_passed else "skipped",
                  "Completa" if coverage_passed else "Há dados após a assinatura" if crypto_passed else "Não avaliada"),
        ]
        if result.reason == "O PDF viola a política de modificações da assinatura":
            checks.append(_step("Política de modificações", "failed", "Violada"))

    return {
        "valid": result.valid,
        "reason": result.reason,
        "recorded_hash": recorded,
        "recalculated_hash": recalculated,
        "signature_base64": public.get("signature_base64"),
        "key_fingerprint": public.get("key_fingerprint"),
        "byte_range": pdf.get("byte_range"),
        "coverage": ("Arquivo inteiro coberto" if result.valid or result.reason == "O PDF viola a política de modificações da assinatura" else
                     "Há dados após a assinatura" if result.reason == "O PDF recebeu alterações após a assinatura" else
                     "Não confirmada"),
        "checks": checks,
    }
