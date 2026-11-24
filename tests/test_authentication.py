"""Testes de autenticação e seleção de chave ativa para o RF07.

As consultas usam uma conexão simulada. Argon2id, RSA e AES-GCM permanecem
reais para que a verificação de senha e a liberação da chave sejam exercitadas.
"""

import base64
import os
import unittest
from unittest.mock import MagicMock, Mock, patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from src.auth.authentication import (
    AuthenticationError,
    AuthorizationError,
    authenticate_user,
    authorize_signing,
)
from src.auth.registration import PASSWORD_HASHER
from src.keys.storage import encrypt_private_key


class AuthenticationTests(unittest.TestCase):
    """Confere que senha e propriedade da chave precedem a liberação do PEM."""

    @classmethod
    def setUpClass(cls) -> None:
        """Prepara um usuário e um envelope cifrado válidos para os testes."""
        cls.password_hash = PASSWORD_HASHER.hash("senha correta")
        cls.master_key = bytes(range(32))
        cls.encoded_master_key = base64.b64encode(cls.master_key).decode()

        # O par RSA-3072 corresponde ao formato gerado pelo cadastro RF01.
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cls.public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        cls.encrypted_private_key = encrypt_private_key(
            private_pem,
            user_id=12,
            public_key=cls.public_key,
            master_key=cls.master_key,
        )

    def setUp(self) -> None:
        """Simula a busca do usuário e a busca posterior de uma chave ativa."""
        self.connection = MagicMock()
        user_cursor = Mock()
        user_cursor.fetchone.return_value = (12, "ada@example.com", self.password_hash)
        self.key_cursor = Mock()
        self.key_cursor.fetchone.return_value = (
            34,
            self.public_key,
            self.encrypted_private_key,
        )
        self.connection.execute.side_effect = [user_cursor, self.key_cursor]

    def test_correct_password_releases_only_owned_active_key(self) -> None:
        """Confirma o fluxo completo de autorização para uma solicitação."""
        with patch.dict(
            os.environ, {"DIGITAL_SIGNATURE_MASTER_KEY": self.encoded_master_key}
        ):
            authorized = authorize_signing(
                self.connection,
                email="  ADA@Example.COM  ",
                password="senha correta",
            )

        # O ID do usuário vem do resultado SQL, e a chave liberada é RSA-3072.
        self.assertEqual((authorized.user_id, authorized.key_id), (12, 34))
        self.assertEqual(authorized.private_key.key_size, 3072)
        self.assertNotIn("private_key", repr(authorized))

        # A primeira consulta usa o e-mail normalizado. A segunda só procura
        # chaves do usuário autenticado com revoked_at ainda NULL.
        user_call, key_call = self.connection.execute.call_args_list
        self.assertEqual(user_call.args[1], ("ada@example.com",))
        self.assertIn("revoked_at IS NULL", key_call.args[0])
        self.assertEqual(key_call.args[1], (12,))

    def test_wrong_password_and_unknown_email_share_generic_error(self) -> None:
        """Não revela a existência da conta nem consulta chaves após falha."""
        wrong_connection = MagicMock()
        wrong_cursor = Mock()
        wrong_cursor.fetchone.return_value = (12, "ada@example.com", self.password_hash)
        wrong_connection.execute.return_value = wrong_cursor

        with self.assertRaises(AuthenticationError) as wrong:
            authenticate_user(
                wrong_connection, email="ada@example.com", password="errada"
            )

        missing_connection = MagicMock()
        missing_cursor = Mock()
        missing_cursor.fetchone.return_value = None
        missing_connection.execute.return_value = missing_cursor
        with self.assertRaises(AuthenticationError) as missing:
            authenticate_user(
                missing_connection, email="naoexiste@example.com", password="errada"
            )

        self.assertEqual(str(wrong.exception), str(missing.exception))
        wrong_connection.execute.assert_called_once()
        missing_connection.execute.assert_called_once()

    def test_bad_password_does_not_read_master_key_or_lookup_signing_key(self) -> None:
        """A senha incorreta encerra o fluxo antes de tocar a chave privada."""
        with patch("src.auth.authentication.load_master_key") as load_key:
            with self.assertRaises(AuthenticationError):
                authorize_signing(
                    self.connection,
                    email="ada@example.com",
                    password="senha errada",
                )

        self.connection.execute.assert_called_once()
        load_key.assert_not_called()

    def test_no_active_key_denies_authorization(self) -> None:
        """Chave ausente ou revogada não libera material para assinatura."""
        self.key_cursor.fetchone.return_value = None

        with self.assertRaises(AuthorizationError):
            authorize_signing(
                self.connection, email="ada@example.com", password="senha correta"
            )

        self.assertEqual(self.connection.execute.call_count, 2)

    def test_requested_key_is_scoped_to_authenticated_user(self) -> None:
        """Um key_id informado nunca dispensa o filtro pelo dono da chave."""
        # O mock representa um ID de outro usuário: a consulta filtrada não
        # encontra linha e o fluxo deve negar a autorização.
        self.key_cursor.fetchone.return_value = None

        with self.assertRaises(AuthorizationError):
            authorize_signing(
                self.connection,
                email="ada@example.com",
                password="senha correta",
                key_id=999,
            )

        key_query, parameters = self.connection.execute.call_args_list[1].args
        self.assertIn("user_id = %s AND id = %s AND revoked_at IS NULL", key_query)
        self.assertEqual(parameters, (12, 999))

    def test_modified_encrypted_key_is_not_released(self) -> None:
        """AES-GCM detecta alteração no banco após autenticação válida."""
        tampered = self.encrypted_private_key[:-1] + bytes(
            [self.encrypted_private_key[-1] ^ 1]
        )
        self.key_cursor.fetchone.return_value = (
            34,
            self.public_key,
            tampered,
        )

        with patch.dict(
            os.environ, {"DIGITAL_SIGNATURE_MASTER_KEY": self.encoded_master_key}
        ):
            with self.assertRaises(InvalidTag):
                authorize_signing(
                    self.connection,
                    email="ada@example.com",
                    password="senha correta",
                )


# Permite executar apenas este conjunto de testes com python -m unittest.
if __name__ == "__main__":
    unittest.main()
