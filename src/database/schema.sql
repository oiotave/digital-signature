-- Estrutura inicial do PostgreSQL para os três conjuntos de dados definidos.
-- IF NOT EXISTS permite repetir a inicialização sem apagar registros existentes.
-- O inicializador Python verifica previamente as colunas para não aceitar um
-- esquema antigo como se estivesse atualizado.

-- Identidade de cada usuário. O cadastro (RF01) e a verificação da senha
-- para autorizar acesso a uma chave (RF07) usam esta tabela.
CREATE TABLE IF NOT EXISTS users (
    -- Chave primária gerada pelo PostgreSQL.
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Nome exibido ao usuário e, futuramente, no carimbo do PDF.
    name TEXT NOT NULL,
    -- Identificador de login; UNIQUE evita dois cadastros com o mesmo valor.
    email TEXT NOT NULL UNIQUE,
    -- Hash Argon2id com salt aleatório produzido durante o cadastro.
    password_hash TEXT NOT NULL
);

-- Par de chaves pertencente a um usuário; vários registros permitem rotação.
CREATE TABLE IF NOT EXISTS user_keys (
    -- Identifica esta versão do par de chaves.
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Impede que uma chave fique associada a um usuário inexistente.
    user_id BIGINT NOT NULL REFERENCES users(id),
    -- Chave pública em PEM, mantida legível para futura verificação.
    public_key TEXT NOT NULL,
    -- Envelope RF02: versão, nonce, ciphertext e tag de AES-256-GCM.
    -- A chave mestra permanece fora deste banco.
    encrypted_private_key BYTEA NOT NULL,
    -- Momento de inclusão da chave, registrado pelo servidor PostgreSQL.
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    -- NULL indica que não há revogação registrada.
    revoked_at TIMESTAMPTZ,
    -- Permite a FK composta em signatures, que comprova a posse da chave.
    UNIQUE (id, user_id)
);

-- Metadados de assinaturas; o PDF em si não está armazenado neste esquema.
CREATE TABLE IF NOT EXISTS signatures (
    -- Identificador único da operação de assinatura.
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    -- Autor responsável, referenciado em users.
    user_id BIGINT NOT NULL REFERENCES users(id),
    -- SHA-256 dos bytes cobertos pelo /ByteRange da assinatura incorporada.
    -- /Contents, que contém o próprio CMS, fica fora do cálculo.
    document_hash BYTEA NOT NULL CHECK (octet_length(document_hash) = 32),
    -- Bytes RSA-PSS copiados do CMS incorporado ao PDF; não são o documento.
    signature BYTEA NOT NULL,
    -- Par de chaves utilizado na operação.
    key_id BIGINT NOT NULL,
    -- Instante da assinatura segundo o servidor PostgreSQL.
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    -- Exige que key_id pertença ao mesmo user_id registrado como autor.
    FOREIGN KEY (key_id, user_id) REFERENCES user_keys(id, user_id)
);

-- Aceleram as futuras consultas de chaves e assinaturas por usuário.
CREATE INDEX IF NOT EXISTS user_keys_user_id_idx ON user_keys(user_id);
CREATE INDEX IF NOT EXISTS signatures_user_id_idx ON signatures(user_id);
