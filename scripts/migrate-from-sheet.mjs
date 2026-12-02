#!/usr/bin/env node
// Copia os atendimentos e as regras da planilha antiga (Google Apps Script) para o D1.
//
// Uso (nesta ordem):
//   1) node scripts/migrate-from-sheet.mjs "<URL /exec do Apps Script>"
//        -> salva backup-planilha-<data>.json (cópia fiel do que a planilha devolveu)
//        -> gera migration-data.sql e mostra quantidade e totais
//   2) npx wrangler d1 execute odontopay --remote --file migration-data.sql
//   3) node scripts/migrate-from-sheet.mjs --verify backup-planilha-<data>.json
//        -> confere no D1 se todos os ids, a quantidade e os totais batem com o backup
//
//   Também aceita --file backup.json no passo 1, para gerar o SQL a partir de um backup salvo.
//
// O JSON esperado é o mesmo que o app antigo lia: { "appointments": [...], "rules": {...} }.
// Pode rodar mais de uma vez: usa INSERT OR REPLACE pelo id do atendimento.

import { readFile, writeFile } from "node:fs/promises";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";

const args = process.argv.slice(2);
const out = "migration-data.sql";

async function load() {
  if (args[0] === "--file" && args[1]) return JSON.parse(await readFile(args[1], "utf8"));
  if (args[0] && /^https:\/\//.test(args[0])) {
    const url = args[0] + (args[0].includes("?") ? "&" : "?") + "t=" + Date.now();
    const res = await fetch(url, { redirect: "follow" });
    if (!res.ok) throw new Error(`Apps Script respondeu HTTP ${res.status}`);
    const raw = await res.text();
    const backup = `backup-planilha-${new Date().toISOString().replace(/[:.]/g, "-")}.json`;
    await writeFile(backup, raw, "utf8");
    console.log(`Backup bruto da planilha salvo em ${backup} (guarde fora do repositório).`);
    return JSON.parse(raw);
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

const money = (v) => Math.round(v * 100) / 100;

// Linhas sem id recebem um id estável (mesmo backup gera sempre o mesmo id), para nada ficar de fora.
const idFor = (a, i) => (a.id ? String(a.id).slice(0, 64) : "mig_" + i + "_" + createHash("sha1").update(JSON.stringify(a)).digest("hex").slice(0, 12));

function summarize(list) {
  return {
    count: list.length,
    amount: money(list.reduce((t, a) => t + Number(a.amount), 0)),
    commission: money(list.reduce((t, a) => t + Number(a.commission), 0)),
    received: list.filter((a) => a.status === "Recebido").length,
  };
}

if (args[0] === "--verify") {
  if (!args[1]) { console.error("Uso: --verify backup-planilha-<data>.json"); process.exit(1); }
  const src = JSON.parse(await readFile(args[1], "utf8"));
  const srcApps = (Array.isArray(src.appointments) ? src.appointments : [])
    .map((a, i) => ({ ...a, id: idFor(a, i) }))
    .filter((a) => Number.isFinite(Number(a.amount)) && a.amount !== "");
  const where = args.includes("--local") ? "--local" : "--remote";
  const raw = execFileSync("npx", ["wrangler", "d1", "execute", "odontopay", where, "--json",
    "--command", "SELECT id, amount, commission, status FROM appointments"], { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
  const dbApps = JSON.parse(raw)[0].results;
  const dbById = new Map(dbApps.map((a) => [a.id, a]));
  const missing = srcApps.filter((a) => !dbById.has(a.id));
  const diffs = srcApps.filter((a) => {
    const d = dbById.get(a.id);
    return d && Number.isFinite(Number(a.amount)) && money(Number(a.amount)) !== money(d.amount);
  });
  const s1 = summarize(srcApps.map((a) => ({ ...a, commission: n(a.commission, 0) }))), s2 = summarize(dbApps);
  console.log("Planilha:", s1);
  console.log("D1:      ", s2);
  if (missing.length) console.log(`FALTANDO no D1 (${missing.length}):`, missing.map((a) => `${a.id} ${a.patientName}`));
  if (diffs.length) console.log(`VALOR DIFERENTE (${diffs.length}):`, diffs.map((a) => `${a.id} ${a.patientName}`));
  const ok = !missing.length && !diffs.length && s2.count >= s1.count && s1.amount === s2.amount && s1.received === s2.received;
  console.log(ok ? "OK: todos os atendimentos da planilha estão no D1 com os mesmos valores." : "ATENÇÃO: a conferência encontrou diferenças. Não desative a planilha ainda.");
  process.exit(ok ? 0 : 1);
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

apps.forEach((a, i) => {
  const date = normDate(a.date) || normDate(a.createdAt);
  const type = /conv/i.test(String(a.type)) ? "Convênio" : "Particular";
  const amount = a.amount === "" ? NaN : n(a.amount, NaN);
  if (!date || !Number.isFinite(amount)) {
    skipped.push(a);
    return;
  }
  const patientName = String(a.patientName || "").trim() || "(sem nome)";
  const pct = n(a.commissionPct, type === "Particular" ? r.pp : r.cp);
  const commission = n(a.commission, Number(((amount * pct) / 100).toFixed(2)));
  const payout = /^\d{4}-\d{2}$/.test(String(a.payoutMonth || "")) ? a.payoutMonth : addMonths(date, type === "Particular" ? r.pm : r.cm);
  const status = a.status === "Recebido" ? "Recebido" : "Pendente";
  const createdAt = a.createdAt ? String(a.createdAt) : new Date(now).toISOString();
  lines.push(
    `INSERT OR REPLACE INTO appointments (id, patient_name, type, amount, commission_pct, commission, date, payout_month, notes, status, created_at, updated_at) VALUES (` +
      [q(idFor(a, i)), q(patientName), q(type), amount, pct, commission, q(date), q(payout), q(a.notes || ""), q(status), q(createdAt), now].join(", ") +
      `);`
  );
});

await writeFile(out, lines.join("\n") + "\n", "utf8");
console.log(`${apps.length - skipped.length} atendimentos + regras gravados em ${out}.`);
console.log("Resumo da planilha:", summarize(apps.filter((a) => !skipped.includes(a)).map((a) => ({ ...a, amount: n(a.amount, 0), commission: n(a.commission, 0) }))));
if (skipped.length) {
  console.log(`ATENÇÃO: ${skipped.length} linha(s) sem data ou valor válidos NÃO entraram. Confira e corrija na planilha:`);
  for (const s of skipped) console.log("  ", JSON.stringify(s));
}
console.log(`Próximo passo: npx wrangler d1 execute odontopay --remote --file ${out}`);
