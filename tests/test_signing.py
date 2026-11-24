"""Testes dos RF10/RF03 com assinatura incorporada real, sem banco ativo.

O PostgreSQL é substituído por uma conexão simulada que devolve os dados de
usuário e chave esperados. O PDF final é reaberto com pypdf e pyHanko para
conferir o carimbo, o CMS e os bytes cobertos por /ByteRange.
"""

import base64
from datetime import datetime, timezone
from io import BytesIO
import os
import unittest
from unittest.mock import MagicMock, Mock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.sign.validation.status import SignatureCoverageLevel
from pyhanko_certvalidator.context import ValidationContext
from pypdf import PdfReader
from reportlab.pdfgen import canvas

from src.auth.authentication import AuthenticationError
from src.auth.registration import PASSWORD_HASHER
from src.documents.stamp import append_signature_stamp
from src.keys.storage import encrypt_private_key
from src.signatures.signing import sign_document


class SigningTests(unittest.TestCase):
    """Exercita carimbo, CMS/PSS incorporado e INSERT de metadados."""

    @classmethod
    def setUpClass(cls) -> None:
        """Cria um usuário simulado, seu par RSA e um PDF simples de entrada."""
        cls.master_key = bytes(range(32))
        cls.encoded_master_key = base64.b64encode(cls.master_key).decode()
        cls.password_hash = PASSWORD_HASHER.hash("senha correta")

        # Este par representa o que RF01 armazenaria por meio do RF02.
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cls.encrypted_private_key = encrypt_private_key(
            private_pem,
            user_id=12,
            public_key=cls.public_key,
            master_key=cls.master_key,
        )

        # A primeira página permite verificar que o carimbo foi acrescentado
        # sem apagar o conteúdo original do documento submetido.
        source = BytesIO()
        source_page = canvas.Canvas(source)
        source_page.drawString(72, 720, "Conteúdo original")
        source_page.save()
        cls.source_pdf = source.getvalue()

    def setUp(self) -> None:
        """Simula as três consultas e o único INSERT do fluxo completo."""
        self.connection = MagicMock()
        user_cursor = Mock()
        user_cursor.fetchone.return_value = (12, "joao@example.com", self.password_hash)
        key_cursor = Mock()
        key_cursor.fetchone.return_value = (34, self.public_key, self.encrypted_private_key)
        name_cursor = Mock()
        name_cursor.fetchone.return_value = ("João da Silva",)
        signature_cursor = Mock()
        self.created_at = datetime(2026, 11, 20, 14, 30, tzinfo=timezone.utc)
        signature_cursor.fetchone.return_value = (56, self.created_at)
        self.connection.execute.side_effect = [
            user_cursor,
            key_cursor,
            name_cursor,
            signature_cursor,
        ]

    def test_signed_pdf_contains_final_stamp_and_valid_pss_signature(self) -> None:
        """Confere a assinatura dentro do PDF e seu vínculo com o banco."""
        with patch.dict(
            os.environ, {"DIGITAL_SIGNATURE_MASTER_KEY": self.encoded_master_key}
        ):
            result = sign_document(
                self.connection,
                email="joao@example.com",
                password="senha correta",
                pdf_data=self.source_pdf,
            )

        # Uma solicitação retorna uma assinatura e seu horário do banco.
        self.connection.transaction.assert_called_once_with()
        self.assertEqual((result.signature_id, result.user_id, result.key_id), (56, 12, 34))
        self.assertEqual(result.created_at, self.created_at)

        # A página original permanece legível; a página final contém o texto
        # exato exigido no RF10, incluindo o nome cadastrado com acento.
        reader = PdfReader(BytesIO(result.pdf_data))
        # Ambas as revisões são incrementais: o PDF original é prefixo exato
        # da saída, seguido pelo carimbo e pelo campo CMS de assinatura.
        self.assertTrue(result.pdf_data.startswith(self.source_pdf))
        self.assertEqual(len(reader.pages), 2)
        self.assertIn("Conteúdo original", reader.pages[0].extract_text())
        self.assertEqual(
            reader.pages[-1].extract_text().strip(),
            "Documento assinado digitalmente por João da Silva",
        )

        # O PDF possui um campo de assinatura real. O hash do banco é o do
        # /ByteRange; /Contents fica de fora para evitar autorreferência.
        pdf_reader = PdfFileReader(BytesIO(result.pdf_data))
        self.assertEqual(len(pdf_reader.embedded_regular_signatures), 1)
        embedded = pdf_reader.embedded_regular_signatures[0]
        signer_info = embedded.signed_data["signer_infos"][0]
        self.assertEqual(result.document_hash, embedded.compute_digest("sha256"))
        self.assertEqual(result.signature, signer_info["signature"].native)
        self.assertEqual(signer_info["signature_algorithm"]["algorithm"].native, "rsassa_pss")
        certificate_public_key = serialization.load_der_public_key(
            embedded.signer_cert.public_key.dump()
        )
        registered_public_key = serialization.load_pem_public_key(self.public_key.encode())
        self.assertEqual(
            certificate_public_key.public_numbers(), registered_public_key.public_numbers()
        )

        # Confiar explicitamente no certificado autoassinado apenas no teste
        # isola a integridade criptográfica da ausência de uma AC pública.
        context = ValidationContext(trust_roots=[embedded.signer_cert], allow_fetching=False)
        status = validate_pdf_signature(embedded, signer_validation_context=context)
        self.assertTrue(status.intact)
        self.assertTrue(status.valid)
        self.assertEqual(status.coverage, SignatureCoverageLevel.ENTIRE_FILE)

        # Alterar um byte coberto pelo /ByteRange invalida a assinatura CMS.
        modified = bytearray(result.pdf_data)
        modified[100] ^= 1
        modified_sig = PdfFileReader(BytesIO(modified)).embedded_regular_signatures[0]
        modified_status = validate_pdf_signature(
            modified_sig, signer_validation_context=context
        )
        self.assertFalse(modified_status.intact)

        # O quarto e último comando SQL é um único INSERT em signatures, com
        # os mesmos hash, assinatura, autor e chave retornados ao chamador.
        self.assertEqual(self.connection.execute.call_count, 4)
        insert_query, values = self.connection.execute.call_args_list[-1].args
        self.assertIn("INSERT INTO signatures", insert_query)
        self.assertIn("clock_timestamp()", insert_query)
        self.assertEqual(values, (12, result.document_hash, result.signature, 34))

    def test_wrong_password_stops_before_stamp_and_insert(self) -> None:
        """RF07 deve bloquear toda a operação de assinatura no início."""
        with patch("src.signatures.signing.append_signature_stamp") as stamp:
            with self.assertRaises(AuthenticationError):
                sign_document(
                    self.connection,
                    email="joao@example.com",
                    password="senha errada",
                    pdf_data=self.source_pdf,
                )

        # Apenas a consulta de autenticação foi executada.
        self.connection.execute.assert_called_once()
        stamp.assert_not_called()

    def test_invalid_pdf_does_not_insert_signature(self) -> None:
        """Falha de leitura do PDF deixa a transação sem assinatura gravada."""
        with patch.dict(
            os.environ, {"DIGITAL_SIGNATURE_MASTER_KEY": self.encoded_master_key}
        ):
            with self.assertRaises(ValueError):
                sign_document(
                    self.connection,
                    email="joao@example.com",
                    password="senha correta",
                    pdf_data="isto não é um PDF".encode("utf-8"),
                )

        # As três consultas ocorreram, mas não houve o quarto comando INSERT.
        self.assertEqual(self.connection.execute.call_count, 3)
        exit_args = self.connection.transaction.return_value.__exit__.call_args.args
        self.assertIs(exit_args[0], ValueError)

    def test_markup_in_name_is_rendered_as_literal_text(self) -> None:
        """O nome não pode injetar marcação no parágrafo do carimbo."""
        output = append_signature_stamp(self.source_pdf, user_name="Ana <Equipe> & Cia")
        last_page = PdfReader(BytesIO(output)).pages[-1]
        self.assertEqual(
            last_page.extract_text().strip(),
            "Documento assinado digitalmente por Ana <Equipe> & Cia",
        )

    def test_unsupported_name_glyph_is_rejected(self) -> None:
        """Evita entregar carimbo com caracteres ausentes da fonte embutida."""
        with self.assertRaises(ValueError):
            append_signature_stamp(self.source_pdf, user_name="李")


# Os testes também podem ser executados diretamente por este arquivo.
if __name__ == "__main__":
    unittest.main()
