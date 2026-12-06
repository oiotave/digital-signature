"""Serve o front e a API no mesmo endereço local, sem menu interativo de CLI."""

import base64
import binascii
import json
import logging
import re
import secrets
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, urlsplit

import psycopg
from cryptography.exceptions import InvalidTag
from psycopg.errors import UniqueViolation

from src.auth.authentication import AuthenticationError, AuthorizationError, KeyMaterialError, authenticate_user
from src.auth.registration import register_user
from src.database.init_db import create_database, create_schema, load_settings
from src.documents.storage import get_document_for_user, list_documents_for_user, submit_document_for_user
from src.keys.storage import load_master_key
from src.signatures.signing import sign_document
from src.signatures.lookup import identify_signature_record
from src.signatures.verification import verify_document
from src.web.diagnostics import signing_details, unmatched_signature_details, verification_details


FRONT_ROOT = Path(__file__).resolve().parents[3] / "front"
SESSION_SECONDS = 8 * 60 * 60
MAX_PDF_BYTES = 25 * 1024 * 1024
MAX_JSON_BYTES = 36 * 1024 * 1024
DOCUMENT_PATH = re.compile(r"^/api/documents/([1-9][0-9]*)/(download|verify|sign)$")
LOG = logging.getLogger(__name__)


class ApiError(Exception):
    """Erro esperado convertido em uma resposta JSON sem detalhes internos."""

    def __init__(self, status: HTTPStatus, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


@dataclass(frozen=True)
class Session:
    """Identidade e proteção CSRF mantidas somente na memória do servidor."""

    user_id: int
    email: str
    csrf_token: str
    expires_at: float


class SessionStore:
    """Sessões opacas com expiração e acesso protegido entre requisições."""

    def __init__(self) -> None:
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def create(self, user_id: int, email: str) -> tuple[str, Session]:
        token = secrets.token_urlsafe(32)
        session = Session(user_id, email, secrets.token_urlsafe(32), time.time() + SESSION_SECONDS)
        with self._lock:
            self._sessions[token] = session
        return token, session

    def get(self, token: str | None) -> Session | None:
        if not token:
            return None
        with self._lock:
            session = self._sessions.get(token)
            if session is not None and session.expires_at <= time.time():
                self._sessions.pop(token, None)
                return None
            return session

    def remove(self, token: str | None) -> None:
        if token:
            with self._lock:
                self._sessions.pop(token, None)


def _document_json(document) -> dict[str, object]:
    """Serializa metadados sem transferir os BYTEA do PostgreSQL na lista."""
    return {
        "id": document.document_id,
        "filename": document.filename,
        "status": document.status,
        "submitted_at": document.submitted_at.isoformat(),
        "signature_id": document.signature_id,
        "signed_at": document.signed_at.isoformat() if document.signed_at else None,
    }


def _pdf_from_json(data: dict[str, object]) -> bytes:
    """Limita tamanho e exige Base64 íntegro antes de processar um PDF."""
    encoded = data.get("pdf_base64")
    if not isinstance(encoded, str) or not encoded:
        raise ApiError(HTTPStatus.BAD_REQUEST, "Informe um PDF")
    try:
        pdf_data = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ApiError(HTTPStatus.BAD_REQUEST, "PDF não está em Base64 válido") from exc
    if not pdf_data or len(pdf_data) > MAX_PDF_BYTES:
        raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "O PDF deve ter até 25 MB")
    return pdf_data


def _text_field(data: dict[str, object], key: str, label: str, limit: int) -> str:
    """Impede que campos pequenos usem o limite reservado para PDFs Base64."""
    value = data.get(key)
    if not isinstance(value, str) or not value or len(value) > limit:
        raise ApiError(HTTPStatus.BAD_REQUEST, f"Informe {label} com até {limit} caracteres")
    return value


class AppServer(ThreadingHTTPServer):
    """Mantém configuração e sessões compartilhadas pelos handlers HTTP."""

    daemon_threads = True

    def __init__(self, address, settings):
        self.settings = settings
        self.sessions = SessionStore()
        super().__init__(address, AppHandler)


class AppHandler(SimpleHTTPRequestHandler):
    """Entrega arquivos de front e encaminha rotas /api para o código Python."""

    server: AppServer

    def __init__(self, *args, **kwargs):
        # O diretório público é somente front/. Credenciais e fontes Python
        # ficam fora dele e não podem ser baixados pelo servidor estático.
        super().__init__(*args, directory=str(FRONT_ROOT), **kwargs)

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        super().end_headers()

    def _check_host(self) -> None:
        host = self.headers.get("Host", "").split(":", 1)[0].lower()
        if host not in {"localhost", "127.0.0.1"}:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Acesse o servidor pelo endereço local")

    def _check_origin(self) -> None:
        # Além do token CSRF das rotas autenticadas, impede que outro site
        # inicie cadastro/login ou ações de escrita usando o navegador local.
        origin = self.headers.get("Origin")
        expected = f"http://{self.headers.get('Host')}"
        if origin is not None and origin != expected:
            raise ApiError(HTTPStatus.FORBIDDEN, "Origem da requisição não permitida")

    def _cookie_token(self) -> str | None:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except Exception:
            return None
        item = cookie.get("assinador_session")
        return item.value if item else None

    def _require_session(self, *, csrf: bool = False) -> Session:
        session = self.server.sessions.get(self._cookie_token())
        if session is None:
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Entre novamente para continuar")
        if csrf and not secrets.compare_digest(
            self.headers.get("X-CSRF-Token", ""), session.csrf_token,
        ):
            raise ApiError(HTTPStatus.FORBIDDEN, "Proteção da sessão inválida")
        return session

    def _connection(self):
        settings = self.server.settings
        return psycopg.connect(
            host=settings["host"], port=settings["port"], user=settings["user"],
            password=settings["password"], dbname=settings["database"],
        )

    def _json_body(self) -> dict[str, object]:
        if self.headers.get_content_type() != "application/json":
            raise ApiError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Envie os dados em JSON")
        try:
            size = int(self.headers.get("Content-Length", "-1"))
        except ValueError as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, "Tamanho da requisição inválido") from exc
        if size < 0 or size > MAX_JSON_BYTES:
            raise ApiError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Requisição muito grande")
        try:
            data = json.loads(self.rfile.read(size))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ApiError(HTTPStatus.BAD_REQUEST, "JSON inválido") from exc
        if not isinstance(data, dict):
            raise ApiError(HTTPStatus.BAD_REQUEST, "Envie um objeto JSON")
        return data

    def _send_json(self, status: HTTPStatus, data: dict[str, object], *, cookie: str | None = None) -> None:
        payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        if cookie is not None:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(payload)

    def _session_cookie(self, token: str, *, clear: bool = False) -> str:
        parts = [f"assinador_session={token}", "Path=/", "HttpOnly", "SameSite=Strict"]
        parts.append(f"Max-Age={0 if clear else SESSION_SECONDS}")
        return "; ".join(parts)

    def _profile(self, connection, session: Session) -> dict[str, object]:
        row = connection.execute(
            "SELECT name, email FROM users WHERE id = %s", (session.user_id,),
        ).fetchone()
        if row is None:
            raise ApiError(HTTPStatus.UNAUTHORIZED, "Conta indisponível")
        return {"id": session.user_id, "name": row[0], "email": row[1]}

    def _handle_error(self, exc: Exception) -> None:
        if isinstance(exc, ApiError):
            self._send_json(exc.status, {"error": exc.message})
        elif isinstance(exc, AuthenticationError):
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Credenciais inválidas"})
        elif isinstance(exc, AuthorizationError):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Chave indisponível para assinatura"})
        elif isinstance(exc, (KeyMaterialError, InvalidTag)):
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Não foi possível usar a chave privada"})
        elif isinstance(exc, ValueError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        elif isinstance(exc, psycopg.Error):
            LOG.exception("Falha no PostgreSQL")
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "Falha ao acessar o PostgreSQL"})
        else:
            LOG.exception("Falha inesperada na API")
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "Falha interna ao processar a solicitação"})

    def do_GET(self) -> None:
        try:
            self._check_host()
            path = urlsplit(self.path).path
            if not path.startswith("/api/"):
                # Apenas o front é público; a API tem cabeçalhos no-store.
                return super().do_GET()
            session = self._require_session()
            if path == "/api/session":
                with self._connection() as connection:
                    profile = self._profile(connection, session)
                return self._send_json(HTTPStatus.OK, {"profile": profile, "csrf_token": session.csrf_token})
            if path == "/api/documents":
                with self._connection() as connection:
                    documents = list_documents_for_user(connection, user_id=session.user_id)
                return self._send_json(HTTPStatus.OK, {"documents": [_document_json(item) for item in documents]})

            match = DOCUMENT_PATH.fullmatch(path)
            if match:
                document_id, action = int(match[1]), match[2]
                if action == "download":
                    return self._download_document(session, document_id)
                if action == "verify":
                    return self._verify_stored(session, document_id)
            raise ApiError(HTTPStatus.NOT_FOUND, "Recurso não encontrado")
        except Exception as exc:
            self._handle_error(exc)

    def do_POST(self) -> None:
        try:
            self._check_host()
            self._check_origin()
            path = urlsplit(self.path).path
            if not path.startswith("/api/"):
                raise ApiError(HTTPStatus.NOT_FOUND, "Recurso não encontrado")
            if path in {"/api/login", "/api/register"}:
                return self._login_or_register(path, self._json_body())
            session = self._require_session(csrf=True)
            if path == "/api/logout":
                self.server.sessions.remove(self._cookie_token())
                return self._send_json(HTTPStatus.OK, {"ok": True}, cookie=self._session_cookie("", clear=True))
            data = self._json_body()
            if path == "/api/sign":
                return self._sign_new(session, data)
            if path == "/api/documents":
                return self._submit_document(session, data)
            if path == "/api/verify":
                return self._verify_upload(data)
            match = DOCUMENT_PATH.fullmatch(path)
            if match and match[2] == "sign":
                return self._sign_stored(session, int(match[1]), data)
            raise ApiError(HTTPStatus.NOT_FOUND, "Recurso não encontrado")
        except Exception as exc:
            self._handle_error(exc)

    def _login_or_register(self, path: str, data: dict[str, object]) -> None:
        email = _text_field(data, "email", "um e-mail", 320)
        password = _text_field(data, "password", "uma senha", 1024)
        with self._connection() as connection:
            if path == "/api/register":
                name = _text_field(data, "name", "um nome", 200)
                try:
                    registered = register_user(connection, name=name, email=email, password=password)
                except UniqueViolation as exc:
                    raise ApiError(HTTPStatus.CONFLICT, "E-mail já cadastrado") from exc
                user_id = registered.user_id
                normalized_email = email.strip().lower()
            else:
                user = authenticate_user(connection, email=email, password=password)
                user_id, normalized_email = user.user_id, user.email
            token, session = self.server.sessions.create(user_id, normalized_email)
            profile = self._profile(connection, session)
        self._send_json(
            HTTPStatus.CREATED if path == "/api/register" else HTTPStatus.OK,
            {"profile": profile, "csrf_token": session.csrf_token},
            cookie=self._session_cookie(token),
        )

    def _sign_new(self, session: Session, data: dict[str, object]) -> None:
        password = _text_field(data, "password", "a senha", 1024)
        filename = _text_field(data, "filename", "o nome do PDF", 255)
        if not filename.lower().endswith(".pdf"):
            raise ApiError(HTTPStatus.BAD_REQUEST, "O arquivo deve ter extensão .pdf")
        pdf_data = _pdf_from_json(data)
        with self._connection() as connection:
            try:
                signed = sign_document(
                    connection, email=session.email, password=password,
                    pdf_data=pdf_data, source_filename=filename,
                )
            except AuthenticationError as exc:
                # A sessão HTTP já foi autenticada pelo cookie. Uma senha
                # incorreta apenas impede esta assinatura; responder 401
                # faria o front confundir a falha com uma sessão expirada.
                raise ApiError(HTTPStatus.FORBIDDEN, "Assinatura não validada") from exc
            technical = signing_details(connection, signed)
        self._send_json(HTTPStatus.CREATED, {
            "document_id": signed.document_id,
            "signature_id": signed.signature_id,
            "created_at": signed.created_at.isoformat(),
            "technical": technical,
            "download_url": f"/api/documents/{signed.document_id}/download",
        })

    def _submit_document(self, session: Session, data: dict[str, object]) -> None:
        filename = _text_field(data, "filename", "o nome do PDF", 255)
        if not filename.lower().endswith(".pdf"):
            raise ApiError(HTTPStatus.BAD_REQUEST, "O arquivo deve ter extensão .pdf")
        pdf_data = _pdf_from_json(data)
        with self._connection() as connection:
            document = submit_document_for_user(
                connection, user_id=session.user_id,
                filename=filename, pdf_data=pdf_data,
            )
        self._send_json(HTTPStatus.CREATED, {"document": _document_json(document)})

    def _sign_stored(self, session: Session, document_id: int, data: dict[str, object]) -> None:
        password = _text_field(data, "password", "a senha", 1024)
        with self._connection() as connection:
            document = get_document_for_user(connection, user_id=session.user_id, document_id=document_id)
            if document is None:
                raise ApiError(HTTPStatus.NOT_FOUND, "Documento não encontrado")
            if document.signature_id is not None:
                raise ApiError(HTTPStatus.CONFLICT, "O documento já foi assinado")
            # sign_document confere a senha novamente, bloqueia a linha e
            # verifica que estes bytes são os originais persistidos.
            try:
                signed = sign_document(
                    connection, email=session.email, password=password,
                    pdf_data=document.original_pdf, document_id=document_id,
                )
            except AuthenticationError as exc:
                # Um documento pendente segue a mesma regra da assinatura
                # imediata: senha errada não remove a sessão do usuário.
                raise ApiError(HTTPStatus.FORBIDDEN, "Assinatura não validada") from exc
            technical = signing_details(connection, signed)
        self._send_json(HTTPStatus.OK, {
            "document_id": signed.document_id,
            "signature_id": signed.signature_id,
            "created_at": signed.created_at.isoformat(),
            "technical": technical,
            "download_url": f"/api/documents/{signed.document_id}/download",
        })

    def _verification_json(self, connection, pdf_data: bytes, signature_id: int) -> dict[str, object]:
        result = verify_document(connection, pdf_data=pdf_data, signature_id=signature_id)
        return {
            "valid": result.valid,
            "reason": result.reason,
            "signature_id": result.signature_id,
            "author": result.user_name,
            "key_id": result.key_id,
            "created_at": result.created_at.isoformat() if result.created_at else None,
            "technical": verification_details(connection, pdf_data=pdf_data, result=result),
        }

    def _verify_upload(self, data: dict[str, object]) -> None:
        pdf_data = _pdf_from_json(data)
        with self._connection() as connection:
            # A identificação usa os bytes RSA-PSS do CMS, que continuam no
            # arquivo quando o conteúdo coberto muda. O resultado encontrado
            # ainda precisa passar por todas as conferências do RF04.
            lookup = identify_signature_record(connection, pdf_data=pdf_data)
            if lookup.signature_id is None:
                reason = lookup.reason or "Assinatura não identificada"
                response = {
                    "valid": False,
                    "reason": reason,
                    "signature_id": None,
                    "author": None,
                    "key_id": None,
                    "created_at": None,
                    "technical": unmatched_signature_details(
                        pdf_data=pdf_data, reason=reason,
                    ),
                }
            else:
                response = self._verification_json(connection, pdf_data, lookup.signature_id)
        self._send_json(HTTPStatus.OK, response)

    def _verify_stored(self, session: Session, document_id: int) -> None:
        with self._connection() as connection:
            document = get_document_for_user(connection, user_id=session.user_id, document_id=document_id)
            if document is None:
                raise ApiError(HTTPStatus.NOT_FOUND, "Documento não encontrado")
            if document.signature_id is None or document.signed_pdf is None:
                raise ApiError(HTTPStatus.CONFLICT, "O documento ainda não possui assinatura")
            response = self._verification_json(connection, document.signed_pdf, document.signature_id)
        self._send_json(HTTPStatus.OK, response)

    def _download_document(self, session: Session, document_id: int) -> None:
        with self._connection() as connection:
            document = get_document_for_user(connection, user_id=session.user_id, document_id=document_id)
        if document is None:
            raise ApiError(HTTPStatus.NOT_FOUND, "Documento não encontrado")
        data = document.signed_pdf if document.signed_pdf is not None else document.original_pdf
        stem = Path(document.filename).stem
        filename = f"{stem}_assinado.pdf" if document.signed_pdf is not None else document.filename
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/pdf")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Disposition", f"attachment; filename*=UTF-8''{quote(filename)}")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)


def main() -> None:
    """Inicializa o esquema e publica a aplicação apenas na máquina local."""
    logging.basicConfig(level=logging.INFO)
    settings = load_settings()
    load_master_key()
    create_database(settings)
    create_schema(settings)
    server = AppServer(("127.0.0.1", 8765), settings)
    print("Assinador Digital: http://localhost:8765/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
