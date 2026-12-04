-- Passkeys (Face ID) — só tabelas novas, nada muda nas existentes.
-- O Worker também cria estas tabelas sozinho (ensurePasskeySchema), então aplicar este arquivo é opcional.

CREATE TABLE IF NOT EXISTS passkeys (
  id            TEXT PRIMARY KEY,           -- credentialId em base64url
  public_key    TEXT NOT NULL,              -- chave pública (JWK)
  alg           INTEGER NOT NULL,           -- -7 (ES256) ou -257 (RS256)
  sign_count    INTEGER NOT NULL DEFAULT 0,
  name          TEXT NOT NULL DEFAULT '',   -- ex.: "iPhone"
  rp_id         TEXT NOT NULL,              -- domínio em que foi criada
  backed_up     INTEGER NOT NULL DEFAULT 0, -- 1 = sincronizada no iCloud
  created_at    INTEGER NOT NULL,
  last_used_at  INTEGER NOT NULL DEFAULT 0
);

-- Desafios de uso único (expiram em 5 minutos)
CREATE TABLE IF NOT EXISTS webauthn_challenges (
  challenge     TEXT PRIMARY KEY,
  purpose       TEXT NOT NULL,              -- 'register' ou 'login'
  session_hash  TEXT NOT NULL DEFAULT '',
  expires_at    INTEGER NOT NULL
);
