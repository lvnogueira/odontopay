-- Cópia bruta do que a planilha antiga devolveu na importação (backup permanente)
CREATE TABLE IF NOT EXISTS import_backups (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at  INTEGER NOT NULL,
  source      TEXT NOT NULL,
  raw         TEXT NOT NULL,
  summary     TEXT NOT NULL
);
