-- Identidade de cada usuário. O cadastro e a verificação da senha
-- para autorizar acesso a uma chave usam esta tabela.
CREATE TABLE IF NOT EXISTS users (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL);

-- Cada usuário pode ter um único par de chaves no projeto. A restrição vale
-- também quando a chave foi revogada: não há fluxo de rotação de chaves.
CREATE TABLE IF NOT EXISTS user_keys (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Dono do par de chaves, usado pelo vínculo composto em signatures.
    user_id BIGINT NOT NULL REFERENCES users(id),
    public_key TEXT NOT NULL,
    encrypted_private_key BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at TIMESTAMPTZ,

    UNIQUE (id, user_id));

-- Metadados de assinaturas; os PDFs ficam na tabela documents abaixo.
CREATE TABLE IF NOT EXISTS signatures (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- RF08: usuário responsável pela operação de assinatura.
    user_id BIGINT NOT NULL REFERENCES users(id),
    document_hash BYTEA NOT NULL CHECK (octet_length(document_hash) = 32),
    signature BYTEA NOT NULL,
    -- RF08: a chave pública usada pode ser obtida em user_keys.public_key.
    key_id BIGINT NOT NULL,
    -- RF09: instante com fuso, registrado pelo servidor PostgreSQL.
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    -- Impede associar à assinatura uma chave pertencente a outro usuário.
    FOREIGN KEY (key_id, user_id) REFERENCES user_keys(id, user_id));

-- Aceleram as futuras consultas de chaves e assinaturas por usuário.
-- O índice único aplica a regra também a tabelas criadas antes desta versão.
-- Uma segunda inserção do mesmo user_id falha mesmo fora do cadastro Python.
CREATE UNIQUE INDEX IF NOT EXISTS user_keys_one_per_user_idx ON user_keys(user_id);
CREATE INDEX IF NOT EXISTS signatures_user_id_idx ON signatures(user_id);
-- A validação de um PDF recebido localiza a linha pelos bytes RSA-PSS do CMS.
-- O índice acelera a busca; a verificação criptográfica completa vem depois.
CREATE INDEX IF NOT EXISTS signatures_signature_idx ON signatures(signature);

-- A chave composta permite que documents confira, no próprio PostgreSQL,
-- que uma assinatura associada pertence ao mesmo usuário do documento.
CREATE UNIQUE INDEX IF NOT EXISTS signatures_id_user_id_idx ON signatures(id, user_id);

-- RF05/RF06: cada submissão permanece disponível mesmo antes de assinar.
-- O original é imutável no fluxo da aplicação; o PDF assinado só aparece após
-- a operação de assinatura. O estado é derivado de signature_id/signed_pdf.
CREATE TABLE IF NOT EXISTS documents (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id),
    filename TEXT NOT NULL CHECK (length(filename) > 0),
    original_pdf BYTEA NOT NULL CHECK (octet_length(original_pdf) > 0),
    signed_pdf BYTEA,
    signature_id BIGINT UNIQUE,
    submitted_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK ((signature_id IS NULL) = (signed_pdf IS NULL)),
    FOREIGN KEY (signature_id, user_id) REFERENCES signatures(id, user_id)
);

CREATE INDEX IF NOT EXISTS documents_user_id_idx ON documents(user_id, submitted_at DESC);
