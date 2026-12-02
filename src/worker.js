// OdontoPay — backend em Cloudflare Workers + D1.
// Serve a API em /api/*; o resto (index.html, sw.js, manifest.json) vem de ./public via Static Assets.
//
// Segredos (wrangler secret put ...):
//   APP_PIN         PIN de acesso (só existe no servidor)
//   GEMINI_API_KEY  chave da API do Google Gemini
// Variáveis (wrangler.jsonc > vars):
//   GEMINI_MODEL      modelo do Gemini (padrão: gemini-2.5-flash)
//   LEGACY_SHEET_URL  URL /exec do Apps Script antigo, importada uma única vez no primeiro login

const SESSION_TTL_MS = 60 * 24 * 60 * 60 * 1000; // 60 dias, renovado com o uso
const FAILS_BEFORE_LOCK = 5;
const BASE_LOCK_MS = 15 * 60 * 1000; // 15 min, dobra a cada bloqueio seguido
const MAX_LOCK_MS = 24 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 256 * 1024;

const TYPES = ["Particular", "Convênio"];
const STATUSES = ["Pendente", "Recebido"];

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }
    try {
      return await handleApi(request, env, url);
    } catch (err) {
      if (err instanceof HttpError) return json({ ok: false, error: err.message }, err.status);
      console.error("Erro na API:", err && err.stack ? err.stack : err);
      return json({ ok: false, error: "Erro interno" }, 500);
    }
  },
};

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function handleApi(request, env, url) {
  const { pathname } = url;
  const method = request.method;

  // Só aceitamos chamadas do próprio site (mesma origem). Sem CORS.
  if (method !== "GET" && method !== "HEAD") {
    const origin = request.headers.get("Origin");
    if (origin && origin !== url.origin) throw new HttpError(403, "Origem não permitida");
  }

  if (pathname === "/api/login" && method === "POST") return login(request, env);

  const session = await requireSession(request, env);

  if (pathname === "/api/logout" && method === "POST") {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(session.tokenHash).run();
    return json({ ok: true });
  }
  if (pathname === "/api/data" && method === "GET") return getData(env);
  if (pathname === "/api/rules" && method === "PUT") return putRules(request, env);

  const m = pathname.match(/^\/api\/appointments\/([A-Za-z0-9_-]{1,64})$/);
  if (m && method === "PUT") return putAppointment(request, env, m[1]);
  if (m && method === "DELETE") return deleteAppointment(env, m[1]);

  if (pathname === "/api/ai/parse" && method === "POST") return aiParse(request, env);
  if (pathname === "/api/ai/edit" && method === "POST") return aiEdit(request, env);

  throw new HttpError(404, "Rota não encontrada");
}

// ==================== AUTENTICAÇÃO ====================

async function login(request, env) {
  if (!env.APP_PIN) throw new HttpError(500, "APP_PIN não configurado no servidor");
  const body = await readJson(request);
  const pin = typeof body.pin === "string" ? body.pin : "";
  const now = Date.now();

  const state = await env.DB.prepare("SELECT fails, lockouts, locked_until FROM auth_state WHERE id = 1").first();
  if (state && state.locked_until > now) {
    return json({ ok: false, error: "locked", lockedUntil: state.locked_until }, 429);
  }

  if (!(await timingSafeEqualStr(pin, String(env.APP_PIN)))) {
    const fails = (state ? state.fails : 0) + 1;
    if (fails >= FAILS_BEFORE_LOCK) {
      const lockouts = (state ? state.lockouts : 0) + 1;
      const lockMs = Math.min(BASE_LOCK_MS * 2 ** (lockouts - 1), MAX_LOCK_MS);
      await env.DB.prepare("UPDATE auth_state SET fails = 0, lockouts = ?, locked_until = ? WHERE id = 1")
        .bind(lockouts, now + lockMs).run();
      return json({ ok: false, error: "locked", lockedUntil: now + lockMs }, 429);
    }
    await env.DB.prepare("UPDATE auth_state SET fails = ? WHERE id = 1").bind(fails).run();
    return json({ ok: false, error: "invalid_pin", remaining: FAILS_BEFORE_LOCK - fails }, 401);
  }

  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const expiresAt = now + SESSION_TTL_MS;
  // Primeiro login de todos: traz os dados da planilha antiga (só acontece uma vez).
  let imported = null;
  try {
    imported = await importFromLegacySheet(env);
  } catch (err) {
    console.error("Falha ao importar a planilha (tenta de novo no próximo login):", err && err.stack ? err.stack : err);
  }

  await env.DB.batch([
    env.DB.prepare("UPDATE auth_state SET fails = 0, lockouts = 0, locked_until = 0 WHERE id = 1"),
    env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(now),
    env.DB.prepare("INSERT INTO sessions (token_hash, created_at, expires_at, last_used_at, user_agent) VALUES (?, ?, ?, ?, ?)")
      .bind(tokenHash, now, expiresAt, now, (request.headers.get("User-Agent") || "").slice(0, 200)),
  ]);
  return json({ ok: true, token, expiresAt, imported });
}

// ==================== IMPORTAÇÃO DA PLANILHA ANTIGA ====================
// Roda no máximo uma vez com sucesso: depois que existe um backup gravado, não faz mais nada.
// Usa INSERT OR IGNORE, então nunca sobrescreve um atendimento que já exista no banco.
async function importFromLegacySheet(env) {
  if (!env.LEGACY_SHEET_URL) return null;
  const done = await env.DB.prepare("SELECT id FROM import_backups LIMIT 1").first();
  if (done) return null;

  const url = env.LEGACY_SHEET_URL + (env.LEGACY_SHEET_URL.includes("?") ? "&" : "?") + "t=" + Date.now();
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) throw new Error("Apps Script respondeu HTTP " + res.status);
  const raw = await res.text();
  const data = JSON.parse(raw);
  if (!data || !Array.isArray(data.appointments)) throw new Error("Resposta da planilha sem lista de atendimentos");

  const now = Date.now();
  const stmts = [];
  const skipped = [];
  let srcAmount = 0;

  // Regras: usa as da planilha; se não vierem, deduz dos atendimentos mais recentes de cada tipo.
  const r = data.rules && typeof data.rules === "object" ? data.rules : {};
  const latest = (type) => data.appointments.find((a) => a && normType(a.type) === type && Number.isFinite(Number(a.commissionPct)));
  const lp = latest("Particular"), lc = latest("Convênio");
  const monthsBetween = (a) => {
    const d = normDate(a && a.date), pm = String((a && a.payoutMonth) || "");
    if (!d || !/^\d{4}-\d{2}$/.test(pm)) return null;
    return (Number(pm.slice(0, 4)) - Number(d.slice(0, 4))) * 12 + Number(pm.slice(5, 7)) - Number(d.slice(5, 7));
  };
  const pick = (...vals) => vals.find((v) => v !== null && v !== undefined && v !== "" && Number.isFinite(Number(v)));
  const rules = {
    particularPct: Number(pick(r.particularPct, lp && lp.commissionPct, 50)),
    particularMonths: Math.trunc(Number(pick(r.particularMonths, monthsBetween(lp), 1))),
    convenioPct: Number(pick(r.convenioPct, lc && lc.commissionPct, 40)),
    convenioMonths: Math.trunc(Number(pick(r.convenioMonths, monthsBetween(lc), 2))),
  };
  stmts.push(env.DB.prepare(
    "UPDATE rules SET particular_pct = ?, particular_months = ?, convenio_pct = ?, convenio_months = ?, updated_at = ? WHERE id = 1 AND updated_at = 0"
  ).bind(rules.particularPct, rules.particularMonths, rules.convenioPct, rules.convenioMonths, now));

  data.appointments.forEach((a, i) => {
    if (!a || typeof a !== "object") { skipped.push({ index: i, motivo: "linha vazia" }); return; }
    const date = normDate(a.date) || normDate(a.createdAt);
    const amount = a.amount === "" || a.amount === null ? NaN : Number(String(a.amount).replace(",", "."));
    if (!date || !Number.isFinite(amount)) { skipped.push({ index: i, id: a.id, patientName: a.patientName, motivo: "sem data ou valor" }); return; }
    const type = normType(a.type);
    const pct = Number.isFinite(Number(a.commissionPct)) && a.commissionPct !== "" ? Number(a.commissionPct) : (type === "Particular" ? rules.particularPct : rules.convenioPct);
    const commission = Number.isFinite(Number(a.commission)) && a.commission !== "" ? Number(a.commission) : Number(((amount * pct) / 100).toFixed(2));
    const offset = type === "Particular" ? rules.particularMonths : rules.convenioMonths;
    const payout = /^\d{4}-\d{2}$/.test(String(a.payoutMonth || "")) ? String(a.payoutMonth) : addMonthsYM(date, offset);
    const id = a.id ? String(a.id).slice(0, 64) : `mig_${i}_${date}`;
    srcAmount += amount;
    stmts.push(env.DB.prepare(
      `INSERT OR IGNORE INTO appointments (id, patient_name, type, amount, commission_pct, commission, date, payout_month, notes, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).bind(id, String(a.patientName || "").trim().slice(0, 200) || "(sem nome)", type, amount, pct, commission, date, payout,
      String(a.notes || "").slice(0, 2000), a.status === "Recebido" ? "Recebido" : "Pendente",
      a.createdAt ? String(a.createdAt).slice(0, 40) : new Date(now).toISOString(), now));
  });

  const summary = {
    linhasPlanilha: data.appointments.length,
    importaveis: data.appointments.length - skipped.length,
    totalValor: Math.round(srcAmount * 100) / 100,
    ignoradas: skipped,
    regras: rules,
  };
  stmts.push(env.DB.prepare("INSERT INTO import_backups (created_at, source, raw, summary) VALUES (?, ?, ?, ?)")
    .bind(now, "apps-script", raw, JSON.stringify(summary)));
  await env.DB.batch(stmts); // tudo ou nada
  return summary;
}

function normType(t) {
  return /conv/i.test(String(t || "")) ? "Convênio" : "Particular";
}

function normDate(v) {
  const s = String(v || "");
  let m = s.match(/^(\d{4}-\d{2}-\d{2})/);
  if (m) return m[1];
  m = s.match(/^(\d{2})\/(\d{2})\/(\d{4})/);
  if (m) return `${m[3]}-${m[2]}-${m[1]}`;
  return null;
}

function addMonthsYM(date, offset) {
  const y = Number(date.slice(0, 4)), mo = Number(date.slice(5, 7)) - 1 + offset;
  const yy = y + Math.floor(mo / 12), mm = ((mo % 12) + 12) % 12 + 1;
  return `${yy}-${String(mm).padStart(2, "0")}`;
}

async function requireSession(request, env) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
  if (!token || token.length > 128) throw new HttpError(401, "Não autenticado");
  const tokenHash = await sha256Hex(token);
  const now = Date.now();
  const row = await env.DB.prepare("SELECT expires_at, last_used_at FROM sessions WHERE token_hash = ?").bind(tokenHash).first();
  if (!row || row.expires_at < now) throw new HttpError(401, "Sessão expirada");
  // Renova a sessão no máximo uma vez por hora para poupar escritas.
  if (now - row.last_used_at > 60 * 60 * 1000) {
    await env.DB.prepare("UPDATE sessions SET last_used_at = ?, expires_at = ? WHERE token_hash = ?")
      .bind(now, now + SESSION_TTL_MS, tokenHash).run();
  }
  return { tokenHash };
}

// ==================== DADOS ====================

async function getData(env) {
  const [apps, rulesRow] = await Promise.all([
    env.DB.prepare("SELECT * FROM appointments ORDER BY date DESC, created_at DESC").all(),
    env.DB.prepare("SELECT * FROM rules WHERE id = 1").first(),
  ]);
  return json({
    ok: true,
    appointments: (apps.results || []).map(rowToAppointment),
    rules: rulesRow ? rowToRules(rulesRow) : null,
  });
}

async function putAppointment(request, env, id) {
  const body = await readJson(request);
  const a = validateAppointment({ ...body, id });
  await env.DB.prepare(
    `INSERT INTO appointments (id, patient_name, type, amount, commission_pct, commission, date, payout_month, notes, status, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET
       patient_name = excluded.patient_name, type = excluded.type, amount = excluded.amount,
       commission_pct = excluded.commission_pct, commission = excluded.commission, date = excluded.date,
       payout_month = excluded.payout_month, notes = excluded.notes, status = excluded.status,
       updated_at = excluded.updated_at`
  ).bind(a.id, a.patientName, a.type, a.amount, a.commissionPct, a.commission, a.date, a.payoutMonth, a.notes, a.status, a.createdAt, Date.now()).run();
  return json({ ok: true });
}

async function deleteAppointment(env, id) {
  await env.DB.prepare("DELETE FROM appointments WHERE id = ?").bind(id).run();
  return json({ ok: true });
}

async function putRules(request, env) {
  const body = await readJson(request);
  const r = {
    particularPct: num(body.particularPct, 0, 100, "particularPct"),
    particularMonths: int(body.particularMonths, 0, 24, "particularMonths"),
    convenioPct: num(body.convenioPct, 0, 100, "convenioPct"),
    convenioMonths: int(body.convenioMonths, 0, 24, "convenioMonths"),
    updatedAt: Number(body.updatedAt) > 0 ? Math.floor(Number(body.updatedAt)) : Date.now(),
  };
  await env.DB.prepare(
    `UPDATE rules SET particular_pct = ?, particular_months = ?, convenio_pct = ?, convenio_months = ?, updated_at = ?
     WHERE id = 1 AND updated_at <= ?`
  ).bind(r.particularPct, r.particularMonths, r.convenioPct, r.convenioMonths, r.updatedAt, r.updatedAt).run();
  return json({ ok: true });
}

function validateAppointment(b) {
  const patientName = str(b.patientName, 1, 200, "patientName");
  if (!TYPES.includes(b.type)) throw new HttpError(400, "type inválido");
  const status = b.status === undefined ? "Pendente" : b.status;
  if (!STATUSES.includes(status)) throw new HttpError(400, "status inválido");
  const date = String(b.date || "");
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) throw new HttpError(400, "date inválida");
  const payoutMonth = String(b.payoutMonth || "");
  if (!/^\d{4}-\d{2}$/.test(payoutMonth)) throw new HttpError(400, "payoutMonth inválido");
  const createdAt = typeof b.createdAt === "string" && b.createdAt.length <= 40 ? b.createdAt : new Date().toISOString();
  return {
    id: b.id,
    patientName,
    type: b.type,
    amount: num(b.amount, 0, 1e7, "amount"),
    commissionPct: num(b.commissionPct, 0, 100, "commissionPct"),
    commission: num(b.commission, 0, 1e7, "commission"),
    date,
    payoutMonth,
    notes: b.notes == null ? "" : str(b.notes, 0, 2000, "notes"),
    status,
    createdAt,
  };
}

function rowToAppointment(r) {
  return {
    id: r.id,
    patientName: r.patient_name,
    type: r.type,
    amount: r.amount,
    commissionPct: r.commission_pct,
    commission: r.commission,
    date: r.date,
    payoutMonth: r.payout_month,
    notes: r.notes,
    status: r.status,
    createdAt: r.created_at,
  };
}

function rowToRules(r) {
  return {
    particularPct: r.particular_pct,
    particularMonths: r.particular_months,
    convenioPct: r.convenio_pct,
    convenioMonths: r.convenio_months,
    updatedAt: r.updated_at,
  };
}

// ==================== IA (GEMINI) ====================

async function aiParse(request, env) {
  const body = await readJson(request);
  const transcript = str(body.transcript, 1, 1000, "transcript");
  const today = new Date().toISOString().slice(0, 10);
  const prompt =
`Você extrai dados de um atendimento odontológico a partir de uma frase falada em português do Brasil.
Hoje é ${today}.
Responda SOMENTE um JSON com as chaves:
- "patientName": nome do paciente, com iniciais maiúsculas ("" se não houver)
- "type": "Particular" ou "Convênio" (use "Convênio" se citar convênio, plano ou operadora como Unimed, Amil, Bradesco, SulAmérica)
- "amount": valor em reais como número (ex.: 350.5), ou "" se não houver
- "notes": procedimento ou observação curta ("" se não houver)

Frase: """${transcript}"""`;
  const parsed = await callGemini(env, prompt);
  if (!parsed) return json({ ok: false, error: "IA indisponível" }, 502);
  const out = {
    patientName: typeof parsed.patientName === "string" ? parsed.patientName.slice(0, 200) : "",
    type: TYPES.includes(parsed.type) ? parsed.type : "Particular",
    amount: Number.isFinite(Number(parsed.amount)) && parsed.amount !== "" ? Number(parsed.amount) : "",
    notes: typeof parsed.notes === "string" ? parsed.notes.slice(0, 2000) : "",
  };
  return json({ ok: true, parsed: out });
}

async function aiEdit(request, env) {
  const body = await readJson(request);
  const transcript = str(body.transcript, 1, 1000, "transcript");
  const rows = await env.DB.prepare(
    "SELECT id, patient_name, type, amount, date, status, notes FROM appointments ORDER BY date DESC, created_at DESC LIMIT 300"
  ).all();
  const list = (rows.results || []).map((r) => ({
    id: r.id, patientName: r.patient_name, type: r.type, amount: r.amount, date: r.date, status: r.status, notes: r.notes,
  }));
  if (list.length === 0) return json({ ok: false, error: "Sem atendimentos" }, 404);

  const prompt =
`Você ajusta um atendimento odontológico já cadastrado a partir de um comando falado em português do Brasil.
Atendimentos cadastrados (JSON): ${JSON.stringify(list)}

Comando: """${transcript}"""

Escolha o atendimento citado (pelo nome do paciente; se houver vários, o mais recente ou o que bater com data/valor citados).
Responda SOMENTE um JSON: {"targetId": "<id>", "updates": {...}}
Em "updates" inclua apenas os campos que o comando muda, entre:
"patientName" (texto), "type" ("Particular" ou "Convênio"), "amount" (número), "date" ("AAAA-MM-DD"),
"notes" (texto), "status" ("Pendente" ou "Recebido"; "pago"/"recebido" = "Recebido").
Se não achar o paciente, responda {"targetId": null, "updates": {}}.`;
  const parsed = await callGemini(env, prompt);
  if (!parsed || !parsed.targetId || !list.some((a) => a.id === parsed.targetId)) {
    return json({ ok: false, error: "Atendimento não identificado" }, 422);
  }
  const u = parsed.updates && typeof parsed.updates === "object" ? parsed.updates : {};
  const updates = {};
  if (typeof u.patientName === "string" && u.patientName.trim()) updates.patientName = u.patientName.trim().slice(0, 200);
  if (TYPES.includes(u.type)) updates.type = u.type;
  if (u.amount !== undefined && u.amount !== null && Number.isFinite(Number(u.amount))) updates.amount = Number(u.amount);
  if (typeof u.date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(u.date)) updates.date = u.date;
  if (typeof u.notes === "string") updates.notes = u.notes.slice(0, 2000);
  if (STATUSES.includes(u.status)) updates.status = u.status;
  return json({ ok: true, edit: { targetId: parsed.targetId, updates } });
}

async function callGemini(env, prompt) {
  if (!env.GEMINI_API_KEY) return null;
  const model = env.GEMINI_MODEL || "gemini-2.5-flash";
  const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-goog-api-key": env.GEMINI_API_KEY },
    body: JSON.stringify({
      contents: [{ role: "user", parts: [{ text: prompt }] }],
      generationConfig: { responseMimeType: "application/json", temperature: 0 },
    }),
  });
  if (!res.ok) {
    console.warn("Gemini respondeu", res.status, (await res.text()).slice(0, 300));
    return null;
  }
  const data = await res.json();
  const text = data?.candidates?.[0]?.content?.parts?.map((p) => p.text || "").join("") || "";
  try {
    return JSON.parse(text.replace(/^```(?:json)?\s*|\s*```$/g, ""));
  } catch {
    return null;
  }
}

// ==================== UTILITÁRIOS ====================

async function readJson(request) {
  const len = Number(request.headers.get("Content-Length") || 0);
  if (len > MAX_BODY_BYTES) throw new HttpError(413, "Requisição grande demais");
  const text = await request.text();
  if (text.length > MAX_BODY_BYTES) throw new HttpError(413, "Requisição grande demais");
  try {
    const v = JSON.parse(text || "{}");
    if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error();
    return v;
  } catch {
    throw new HttpError(400, "JSON inválido");
  }
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function str(v, min, max, field) {
  if (typeof v !== "string") throw new HttpError(400, `${field} inválido`);
  const s = v.trim();
  if (s.length < min || s.length > max) throw new HttpError(400, `${field} inválido`);
  return s;
}

function num(v, min, max, field) {
  const n = Number(v);
  if (!Number.isFinite(n) || n < min || n > max) throw new HttpError(400, `${field} inválido`);
  return n;
}

function int(v, min, max, field) {
  const n = num(v, min, max, field);
  if (!Number.isInteger(n)) throw new HttpError(400, `${field} inválido`);
  return n;
}

function randomToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256Hex(s) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Compara via HMAC para não vazar tempo/tamanho.
async function timingSafeEqualStr(a, b) {
  const key = await crypto.subtle.importKey("raw", crypto.getRandomValues(new Uint8Array(32)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.sign("HMAC", key, enc.encode(a)),
    crypto.subtle.sign("HMAC", key, enc.encode(b)),
  ]);
  const x = new Uint8Array(ha), y = new Uint8Array(hb);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
