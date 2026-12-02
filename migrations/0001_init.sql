-- Esquema inicial do OdontoPay (Cloudflare D1)

CREATE TABLE IF NOT EXISTS appointments (
  id              TEXT PRIMARY KEY,
  patient_name    TEXT NOT NULL,
  type            TEXT NOT NULL CHECK (type IN ('Particular', 'Convênio')),
  amount          REAL NOT NULL,
  commission_pct  REAL NOT NULL,
  commission      REAL NOT NULL,
  date            TEXT NOT NULL,          -- AAAA-MM-DD
  payout_month    TEXT NOT NULL,          -- AAAA-MM
  notes           TEXT NOT NULL DEFAULT '',
  status          TEXT NOT NULL DEFAULT 'Pendente' CHECK (status IN ('Pendente', 'Recebido')),
  created_at      TEXT NOT NULL,          -- ISO 8601
  updated_at      INTEGER NOT NULL        -- epoch ms
);

CREATE INDEX IF NOT EXISTS idx_appointments_date ON appointments (date);

-- Regras de comissão: uma única linha (id = 1)
CREATE TABLE IF NOT EXISTS rules (
  id                 INTEGER PRIMARY KEY CHECK (id = 1),
  particular_pct     REAL NOT NULL,
  particular_months  INTEGER NOT NULL,
  convenio_pct       REAL NOT NULL,
  convenio_months    INTEGER NOT NULL,
  updated_at         INTEGER NOT NULL
);

INSERT OR IGNORE INTO rules (id, particular_pct, particular_months, convenio_pct, convenio_months, updated_at)
VALUES (1, 50, 1, 40, 2, 0);

-- Sessões: guardamos só o hash SHA-256 do token, nunca o token em si
CREATE TABLE IF NOT EXISTS sessions (
  token_hash    TEXT PRIMARY KEY,
  created_at    INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL,
  last_used_at  INTEGER NOT NULL,
  user_agent    TEXT NOT NULL DEFAULT ''
);

-- Controle de tentativas de PIN (global, uma linha). Bloqueio exponencial.
CREATE TABLE IF NOT EXISTS auth_state (
  id            INTEGER PRIMARY KEY CHECK (id = 1),
  fails         INTEGER NOT NULL DEFAULT 0,
  lockouts      INTEGER NOT NULL DEFAULT 0,
  locked_until  INTEGER NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO auth_state (id, fails, lockouts, locked_until) VALUES (1, 0, 0, 0);
