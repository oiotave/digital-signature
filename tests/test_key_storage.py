"""Testes de segurança e persistência lógica da implementação do RF02.

A conexão PostgreSQL é simulada porque estes testes verificam os parâmetros
enviados à instrução INSERT. Um teste de integração com servidor real poderá
ser acrescentado quando houver banco configurado para o projeto.
"""

import base64
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from src.keys.storage import (
    decrypt_private_key,
    encrypt_private_key,
    load_master_key,
    store_user_key,
)


class KeyStorageTests(unittest.TestCase):
    """Exercita cifragem, autenticação dos dados e validação do par RSA."""

    @classmethod
    def setUpClass(cls) -> None:
        """Gera uma vez um par RSA-3072 válido para os testes de persistência."""
        # A geração ocorre apenas no teste: RF02 recebe chaves já prontas.
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        # PKCS8 é uma representação PEM da chave privada usada como entrada.
        cls.rsa_private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        # A chave pública correspondente precisa ser fornecida em formato PEM.
        cls.rsa_public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()

    def setUp(self) -> None:
        """Prepara dados determinísticos para os testes de envelope AES-GCM."""
        # A chave de teste nunca é usada como chave mestra da aplicação.
        self.master_key = bytes(range(32))
        # Os testes da função de cifragem não precisam de um PEM RSA válido.
        self.private_key_pem = b"-----BEGIN PRIVATE KEY-----\nexample\n-----END PRIVATE KEY-----"
        self.public_key = "-----BEGIN PUBLIC KEY-----\nexample\n-----END PUBLIC KEY-----"

    def test_encryption_round_trip_uses_fresh_nonce(self) -> None:
        """Confirma recuperação do texto e saída diferente para duas cifragens."""
        # A entrada e a chave mestra são as mesmas em ambas as chamadas.
        first = encrypt_private_key(
            self.private_key_pem,
            user_id=7,
            public_key=self.public_key,
            master_key=self.master_key,
        )
        second = encrypt_private_key(
            self.private_key_pem,
            user_id=7,
            public_key=self.public_key,
            master_key=self.master_key,
        )

        # Nonces novos devem produzir envelopes distintos.
        self.assertNotEqual(first, second)
        # Nenhum trecho inteiro da chave privada deve aparecer no valor salvo.
        self.assertNotIn(self.private_key_pem, first)
        # O envelope deve recuperar exatamente os bytes fornecidos.
        self.assertEqual(
            decrypt_private_key(
                first,
                user_id=7,
                public_key=self.public_key,
                master_key=self.master_key,
            ),
            self.private_key_pem,
        )

    def test_modified_ciphertext_or_owner_is_rejected(self) -> None:
        """Exige falha de autenticação para dados ou vínculo alterados."""
        encrypted = encrypt_private_key(
            self.private_key_pem,
            user_id=7,
            public_key=self.public_key,
            master_key=self.master_key,
        )
        # Inverte um bit da tag sem modificar os demais bytes do envelope.
        tampered = encrypted[:-1] + bytes([encrypted[-1] ^ 1])

        # A tag de GCM deve detectar alteração do valor criptografado.
        with self.assertRaises(InvalidTag):
            decrypt_private_key(
                tampered,
                user_id=7,
                public_key=self.public_key,
                master_key=self.master_key,
            )
        # user_id faz parte dos dados autenticados, mesmo sem estar cifrado.
        with self.assertRaises(InvalidTag):
            decrypt_private_key(
                encrypted,
                user_id=8,
                public_key=self.public_key,
                master_key=self.master_key,
            )
        # A chave pública também é autenticada como parte do vínculo do par.
        with self.assertRaises(InvalidTag):
            decrypt_private_key(
                encrypted,
                user_id=7,
                public_key=self.public_key + "changed",
                master_key=self.master_key,
            )

    def test_master_key_must_be_32_bytes_of_base64(self) -> None:
        """Recusa segredo mal codificado e chave AES com tamanho incorreto."""
        # Caracteres fora do alfabeto Base64 não são ignorados silenciosamente.
        with patch.dict(os.environ, {"DIGITAL_SIGNATURE_MASTER_KEY": "invalid!"}):
            with self.assertRaises(ValueError):
                load_master_key()
        # Base64 válido ainda precisa decodificar para 32 bytes.
        with patch.dict(
            os.environ,
            {"DIGITAL_SIGNATURE_MASTER_KEY": base64.b64encode(b"short").decode()},
        ):
            with self.assertRaises(ValueError):
                load_master_key()

    def test_master_key_can_be_loaded_from_private_dotenv_file(self) -> None:
        """Usa .env local se a variável de ambiente não estiver definida."""
        with TemporaryDirectory() as directory:
            env_file = Path(directory) / ".env"
            env_file.write_text(
                "DIGITAL_SIGNATURE_MASTER_KEY="
                + base64.b64encode(self.master_key).decode()
                + "\n",
                encoding="utf-8",
            )
            env_file.chmod(0o600)

            # O teste troca apenas o caminho local; não escreve um segredo na
            # raiz real do projeto e não modifica o ambiente do usuário.
            with patch("src.keys.storage._ENV_FILE", env_file):
                with patch.dict(os.environ, {}, clear=True):
                    self.assertEqual(load_master_key(), self.master_key)

    def test_dotenv_requires_private_permissions(self) -> None:
        """Recusa uma chave local legível por outros usuários do sistema."""
        with TemporaryDirectory() as directory:
            env_file = Path(directory) / ".env"
            env_file.write_text(
                "DIGITAL_SIGNATURE_MASTER_KEY="
                + base64.b64encode(self.master_key).decode()
                + "\n",
                encoding="utf-8",
            )
            env_file.chmod(0o644)

            with patch("src.keys.storage._ENV_FILE", env_file):
                with patch.dict(os.environ, {}, clear=True):
                    with self.assertRaises(ValueError):
                        load_master_key()

    def test_explicit_environment_key_takes_precedence_over_dotenv(self) -> None:
        """A implantação pode substituir o arquivo local sem editá-lo."""
        with TemporaryDirectory() as directory:
            env_file = Path(directory) / ".env"
            env_file.write_text(
                "DIGITAL_SIGNATURE_MASTER_KEY="
                + base64.b64encode(bytes(reversed(range(32)))).decode()
                + "\n",
                encoding="utf-8",
            )
            env_file.chmod(0o600)

            with patch("src.keys.storage._ENV_FILE", env_file):
                with patch.dict(
                    os.environ,
                    {"DIGITAL_SIGNATURE_MASTER_KEY": base64.b64encode(self.master_key).decode()},
                ):
                    self.assertEqual(load_master_key(), self.master_key)

    def test_database_receives_only_encrypted_private_key(self) -> None:
        """Verifica o contrato do INSERT sem depender de servidor PostgreSQL."""
        # fetchone simula o ID devolvido pelo RETURNING id.
        connection = Mock()
        connection.execute.return_value.fetchone.return_value = (42,)
        # A função pública busca a chave mestra no ambiente em tempo de uso.
        encoded = base64.b64encode(self.master_key).decode()

        with patch.dict(os.environ, {"DIGITAL_SIGNATURE_MASTER_KEY": encoded}):
            key_id = store_user_key(
                connection,
                user_id=7,
                public_key=self.rsa_public_pem,
                private_key_pem=self.rsa_private_pem,
            )

        # O identificador retornado deve ser o mesmo informado pelo banco.
        self.assertEqual(key_id, 42)
        query, parameters = connection.execute.call_args.args
        self.assertIn("INSERT INTO user_keys", query)
        self.assertEqual(parameters[:2], (7, self.rsa_public_pem))
        # O terceiro parâmetro é o envelope cifrado, sem o PEM privado visível.
        self.assertNotIn(self.rsa_private_pem, parameters[2])
        # A decifragem confirma que o banco receberia um valor utilizável.
        self.assertEqual(
            decrypt_private_key(
                parameters[2],
                user_id=7,
                public_key=self.rsa_public_pem,
                master_key=self.master_key,
            ),
            self.rsa_private_pem,
        )

    def test_mismatched_key_pair_is_not_stored(self) -> None:
        """Impede associar uma chave pública que não corresponde à privada."""
        connection = Mock()
        encoded = base64.b64encode(self.master_key).decode()

        # A chave pública fictícia não pertence ao par RSA gerado no fixture.
        with patch.dict(os.environ, {"DIGITAL_SIGNATURE_MASTER_KEY": encoded}):
            with self.assertRaises(ValueError):
                store_user_key(
                    connection,
                    user_id=7,
                    public_key=self.public_key,
                    private_key_pem=self.rsa_private_pem,
                )

        # A falha ocorre antes de qualquer tentativa de INSERT.
        connection.execute.assert_not_called()

    def test_non_3072_bit_key_is_not_stored(self) -> None:
        """Aplica RNF04 mesmo quando o par menor é matematicamente válido."""
        # Um par RSA-2048 serve apenas como entrada rejeitada neste teste.
        smaller_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_pem = smaller_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_pem = smaller_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        connection = Mock()
        encoded = base64.b64encode(self.master_key).decode()

        with patch.dict(os.environ, {"DIGITAL_SIGNATURE_MASTER_KEY": encoded}):
            with self.assertRaises(ValueError):
                store_user_key(
                    connection,
                    user_id=7,
                    public_key=public_pem,
                    private_key_pem=private_pem,
                )

        # Tamanho inválido também não deve chegar ao PostgreSQL.
        connection.execute.assert_not_called()


# Permite executar este arquivo isoladamente, além da descoberta de testes.
if __name__ == "__main__":
    unittest.main()

