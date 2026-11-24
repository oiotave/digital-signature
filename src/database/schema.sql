-- Identidade de cada usuário. O cadastro e a verificação da senha
-- para autorizar acesso a uma chave usam esta tabela.
CREATE TABLE IF NOT EXISTS users (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL);

-- Par de chaves pertencente a um usuário; vários registros permitem rotação.
CREATE TABLE IF NOT EXISTS user_keys (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id),
    public_key TEXT NOT NULL,
    encrypted_private_key BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at TIMESTAMPTZ,

    UNIQUE (id, user_id));

-- Metadados de assinaturas; o PDF em si não está armazenado neste esquema.
CREATE TABLE IF NOT EXISTS signatures (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id BIGINT NOT NULL REFERENCES users(id),
    document_hash BYTEA NOT NULL CHECK (octet_length(document_hash) = 32),
    signature BYTEA NOT NULL,
    key_id BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (key_id, user_id) REFERENCES user_keys(id, user_id));

-- Aceleram as futuras consultas de chaves e assinaturas por usuário.
CREATE INDEX IF NOT EXISTS user_keys_user_id_idx ON user_keys(user_id);
CREATE INDEX IF NOT EXISTS signatures_user_id_idx ON signatures(user_id);
