#!/usr/bin/env node
// Copia os atendimentos e as regras da planilha antiga (Google Apps Script) para o D1.
//
// Uso:
//   node scripts/migrate-from-sheet.mjs "<URL /exec do Apps Script>"            -> gera migration-data.sql
//   node scripts/migrate-from-sheet.mjs --file backup.json                     -> a partir de um JSON salvo
//   npx wrangler d1 execute odontopay --remote --file migration-data.sql      -> grava no banco
//
// O JSON esperado é o mesmo que o app antigo lia: { "appointments": [...], "rules": {...} }.
// Pode rodar mais de uma vez: usa INSERT OR REPLACE pelo id do atendimento.

import { readFile, writeFile } from "node:fs/promises";

const args = process.argv.slice(2);
const out = "migration-data.sql";

async function load() {
  if (args[0] === "--file" && args[1]) return JSON.parse(await readFile(args[1], "utf8"));
  if (args[0] && /^https:\/\//.test(args[0])) {
    const url = args[0] + (args[0].includes("?") ? "&" : "?") + "t=" + Date.now();
    const res = await fetch(url, { redirect: "follow" });
    if (!res.ok) throw new Error(`Apps Script respondeu HTTP ${res.status}`);
    return res.json();
  }
  console.error('Uso: node scripts/migrate-from-sheet.mjs "<URL do Apps Script>"  |  --file backup.json');
  process.exit(1);
}

const q = (v) => (v === null || v === undefined ? "NULL" : `'${String(v).replace(/'/g, "''")}'`);
const n = (v, d = 0) => (Number.isFinite(Number(v)) ? Number(v) : d);

function normDate(v) {
  const s = String(v || "");
  const m = s.match(/^(\d{4}-\d{2}-\d{2})/);
  if (m) return m[1];
  const br = s.match(/^(\d{2})\/(\d{2})\/(\d{4})/);
  if (br) return `${br[3]}-${br[2]}-${br[1]}`;
  const d = new Date(s);
  return isNaN(d) ? null : d.toISOString().slice(0, 10);
}

function addMonths(date, offset) {
  const [y, m] = date.split("-").map(Number);
  const d = new Date(y, m - 1 + offset, 1);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}`;
}

const data = await load();
const apps = Array.isArray(data.appointments) ? data.appointments : [];
const rules = data.rules || {};
const now = Date.now();
const lines = [];
const skipped = [];

const r = {
  pp: n(rules.particularPct, 50), pm: Math.trunc(n(rules.particularMonths, 1)),
  cp: n(rules.convenioPct, 40), cm: Math.trunc(n(rules.convenioMonths, 2)),
};
lines.push(
  `UPDATE rules SET particular_pct = ${r.pp}, particular_months = ${r.pm}, convenio_pct = ${r.cp}, convenio_months = ${r.cm}, updated_at = ${n(rules.updatedAt, now) || now} WHERE id = 1;`
);

for (const a of apps) {
  const date = normDate(a.date);
  const type = /conv/i.test(String(a.type)) ? "Convênio" : "Particular";
  const amount = n(a.amount, NaN);
  if (!a.id || !a.patientName || !date || !Number.isFinite(amount)) {
    skipped.push(a);
    continue;
  }
  const pct = n(a.commissionPct, type === "Particular" ? r.pp : r.cp);
  const commission = n(a.commission, Number(((amount * pct) / 100).toFixed(2)));
  const payout = /^\d{4}-\d{2}$/.test(String(a.payoutMonth || "")) ? a.payoutMonth : addMonths(date, type === "Particular" ? r.pm : r.cm);
  const status = a.status === "Recebido" ? "Recebido" : "Pendente";
  const createdAt = a.createdAt ? String(a.createdAt) : new Date(now).toISOString();
  lines.push(
    `INSERT OR REPLACE INTO appointments (id, patient_name, type, amount, commission_pct, commission, date, payout_month, notes, status, created_at, updated_at) VALUES (` +
      [q(String(a.id).slice(0, 64)), q(String(a.patientName).trim()), q(type), amount, pct, commission, q(date), q(payout), q(a.notes || ""), q(status), q(createdAt), now].join(", ") +
      `);`
  );
}

await writeFile(out, lines.join("\n") + "\n", "utf8");
console.log(`${apps.length - skipped.length} atendimentos + regras gravados em ${out}.`);
if (skipped.length) {
  console.log(`${skipped.length} linha(s) ignoradas por falta de id/nome/data/valor:`);
  for (const s of skipped) console.log("  ", JSON.stringify(s));
}
console.log(`Próximo passo: npx wrangler d1 execute odontopay --remote --file ${out}`);
