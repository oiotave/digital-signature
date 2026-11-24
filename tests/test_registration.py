"""Testes do cadastro RF01 sem exigir um servidor PostgreSQL ativo.

Uma conexão simulada permite examinar os parâmetros enviados aos dois INSERTs.
Os testes criptográficos usam RSA e Argon2id reais das bibliotecas instaladas.
"""

import base64
import os
import unittest
from unittest.mock import MagicMock, Mock, patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from src.auth.registration import PASSWORD_HASHER, register_user
from src.keys.storage import decrypt_private_key


class RegistrationTests(unittest.TestCase):
    """Confere entrada, persistência atômica e material criptográfico."""

    def setUp(self) -> None:
        """Prepara uma conexão falsa que devolve IDs para usuário e chave."""
        # A conexão falsa disponibiliza o protocolo de contexto transaction().
        self.connection = MagicMock()
        user_cursor = Mock()
        user_cursor.fetchone.return_value = (12,)
        key_cursor = Mock()
        key_cursor.fetchone.return_value = (34,)
        self.connection.execute.side_effect = [user_cursor, key_cursor]

        # A chave mestra de teste é estável para permitir decifrar o parâmetro
        # enviado ao segundo INSERT; não é um segredo de produção.
        self.master_key = bytes(range(32))
        self.encoded_master_key = base64.b64encode(self.master_key).decode()

    def test_registration_stores_argon2id_hash_and_encrypted_rsa_pair(self) -> None:
        """Exercita o fluxo inteiro do RF01 com as primitivas reais."""
        # O cadastro recebe a chave mestra do ambiente e não de uma tabela.
        with patch.dict(
            os.environ, {"DIGITAL_SIGNATURE_MASTER_KEY": self.encoded_master_key}
        ):
            result = register_user(
                self.connection,
                name="  Ada Lovelace  ",
                email="  ADA@Example.COM  ",
                password="senha de teste",
            )

        # Ambos os registros devem estar dentro do mesmo bloco transacional.
        self.connection.transaction.assert_called_once_with()
        self.assertEqual((result.user_id, result.key_id), (12, 34))
        self.assertEqual(self.connection.execute.call_count, 2)

        user_call, key_call = self.connection.execute.call_args_list
        user_sql, user_values = user_call.args
        key_sql, key_values = key_call.args

        # O usuário é inserido com nome normalizado, e-mail normalizado e um
        # hash Argon2id, nunca com a senha em texto puro.
        self.assertIn("INSERT INTO users", user_sql)
        self.assertEqual(user_values[:2], ("Ada Lovelace", "ada@example.com"))
        self.assertTrue(user_values[2].startswith("$argon2id$"))
        self.assertNotEqual(user_values[2], "senha de teste")
        self.assertTrue(PASSWORD_HASHER.verify(user_values[2], "senha de teste"))

        # O segundo INSERT guarda a chave pública e o envelope AES-GCM.
        self.assertIn("INSERT INTO user_keys", key_sql)
        self.assertEqual(key_values[:2], (12, result.public_key))
        private_pem = decrypt_private_key(
            key_values[2],
            user_id=12,
            public_key=result.public_key,
            master_key=self.master_key,
        )
        self.assertNotIn(private_pem, key_values[2])

        # A chave recuperada tem 3072 bits e corresponde à pública retornada.
        private_key = serialization.load_pem_private_key(private_pem, password=None)
        public_key = serialization.load_pem_public_key(result.public_key.encode())
        self.assertIsInstance(private_key, rsa.RSAPrivateKey)
        self.assertEqual(private_key.key_size, 3072)
        self.assertEqual(
            private_key.public_key().public_numbers(), public_key.public_numbers()
        )

    def test_invalid_email_does_not_start_transaction(self) -> None:
        """Rejeita entrada malformada antes de gerar chaves ou tocar o banco."""
        with self.assertRaises(ValueError):
            register_user(
                self.connection,
                name="Ada Lovelace",
                email="sem-arroba",
                password="senha de teste",
            )

        self.connection.transaction.assert_not_called()
        self.connection.execute.assert_not_called()

    def test_missing_master_key_does_not_insert_user(self) -> None:
        """Evita usuário sem chave quando o segredo AES não está configurado."""
        with patch.dict(os.environ, {"DIGITAL_SIGNATURE_MASTER_KEY": ""}):
            with self.assertRaises(ValueError):
                register_user(
                    self.connection,
                    name="Ada Lovelace",
                    email="ada@example.com",
                    password="senha de teste",
                )

        self.connection.transaction.assert_not_called()
        self.connection.execute.assert_not_called()

    def test_key_insert_failure_leaves_transaction_with_error(self) -> None:
        """Propaga a falha do segundo INSERT para o contexto transacional."""
        # O primeiro INSERT devolve o ID do usuário; o segundo falha antes de
        # devolver o ID da chave. O Psycopg fará rollback nessa saída com erro.
        user_cursor = Mock()
        user_cursor.fetchone.return_value = (12,)
        self.connection.execute.side_effect = [
            user_cursor,
            RuntimeError("falha simulada ao gravar a chave"),
        ]

        with patch.dict(
            os.environ, {"DIGITAL_SIGNATURE_MASTER_KEY": self.encoded_master_key}
        ):
            with self.assertRaises(RuntimeError):
                register_user(
                    self.connection,
                    name="Ada Lovelace",
                    email="ada@example.com",
                    password="senha de teste",
                )

        # __exit__ recebe a exceção em vez de uma saída de sucesso. O mock não
        # executa rollback real; isso depende do contexto Psycopg em produção.
        exit_args = self.connection.transaction.return_value.__exit__.call_args.args
        self.assertIs(exit_args[0], RuntimeError)


# Permite rodar este módulo sozinho, além da descoberta pelo unittest.
if __name__ == "__main__":
    unittest.main()
