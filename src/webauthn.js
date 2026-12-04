// Verificação de passkeys (WebAuthn) sem dependências externas, só com WebCrypto.
// Usado pelo Worker para conferir no servidor o Face ID / código do iPhone.
//
// Suporta os algoritmos que o iPhone e os navegadores usam para passkeys:
//   ES256 (-7)  ECDSA P-256 com SHA-256 (iPhone, Mac, Android)
//   RS256 (-257) RSASSA-PKCS1-v1_5 com SHA-256 (Windows Hello)
// Atestação: pedimos "none", então só conferimos os dados do autenticador.

export const ALG_ES256 = -7;
export const ALG_RS256 = -257;

const FLAG_UP = 0x01; // usuário presente
const FLAG_UV = 0x04; // usuário verificado (Face ID / Touch ID / código)
const FLAG_BS = 0x10; // passkey sincronizada (iCloud Keychain)
const FLAG_AT = 0x40; // dados da credencial presentes
const FLAG_ED = 0x80; // extensões presentes

export class WebAuthnError extends Error {}

// ==================== base64url ====================

export function b64urlToBytes(s) {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*={0,2}$/.test(s)) throw new WebAuthnError("base64url inválido");
  const b64 = s.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "===".slice((b64.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToB64url(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < b.length; i++) bin += String.fromCharCode(b[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// ==================== CBOR (subconjunto usado pelo WebAuthn) ====================

export function decodeCbor(bytes, offset = 0) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = offset;
  let depth = 0;

  const need = (n) => {
    if (pos + n > bytes.length) throw new WebAuthnError("CBOR truncado");
  };
  const readLen = (info) => {
    if (info < 24) return info;
    if (info === 24) { need(1); return bytes[pos++]; }
    if (info === 25) { need(2); const v = view.getUint16(pos); pos += 2; return v; }
    if (info === 26) { need(4); const v = view.getUint32(pos); pos += 4; return v; }
    if (info === 27) {
      need(8);
      const v = view.getBigUint64(pos); pos += 8;
      if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new WebAuthnError("CBOR: inteiro grande demais");
      return Number(v);
    }
    throw new WebAuthnError("CBOR: tamanho indefinido não suportado");
  };
  const item = () => {
    if (++depth > 16) throw new WebAuthnError("CBOR: aninhamento demais");
    need(1);
    const first = bytes[pos++];
    const major = first >> 5;
    const info = first & 0x1f;
    let out;
    switch (major) {
      case 0: out = readLen(info); break;
      case 1: out = -1 - readLen(info); break;
      case 2: { const n = readLen(info); need(n); out = bytes.slice(pos, pos + n); pos += n; break; }
      case 3: { const n = readLen(info); need(n); out = new TextDecoder().decode(bytes.subarray(pos, pos + n)); pos += n; break; }
      case 4: { const n = readLen(info); out = []; for (let i = 0; i < n; i++) out.push(item()); break; }
      case 5: {
        const n = readLen(info);
        out = new Map();
        for (let i = 0; i < n; i++) { const k = item(); out.set(k, item()); }
        break;
      }
      case 7:
        if (info === 20) out = false;
        else if (info === 21) out = true;
        else if (info === 22) out = null;
        else throw new WebAuthnError("CBOR: valor simples não suportado");
        break;
      default:
        throw new WebAuthnError("CBOR: tipo não suportado");
    }
    depth--;
    return out;
  };
  const value = item();
  return { value, offset: pos };
}

// ==================== Dados do autenticador ====================

export function parseAuthData(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 37) throw new WebAuthnError("authenticatorData curto");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const out = {
    rpIdHash: bytes.slice(0, 32),
    flags: bytes[32],
    signCount: view.getUint32(33),
  };
  let pos = 37;
  if (out.flags & FLAG_AT) {
    if (bytes.length < pos + 18) throw new WebAuthnError("authenticatorData sem credencial");
    pos += 16; // aaguid
    const idLen = view.getUint16(pos); pos += 2;
    if (idLen < 1 || idLen > 1023 || bytes.length < pos + idLen) throw new WebAuthnError("credentialId inválido");
    out.credentialId = bytes.slice(pos, pos + idLen); pos += idLen;
    const cose = decodeCbor(bytes, pos);
    out.cosePublicKey = cose.value;
    pos = cose.offset;
  }
  if (out.flags & FLAG_ED) {
    pos = decodeCbor(bytes, pos).offset;
  }
  if (pos !== bytes.length) throw new WebAuthnError("authenticatorData com bytes sobrando");
  return out;
}

// Chave COSE -> JWK (formato que guardamos no banco e importamos no WebCrypto)
export function coseToJwk(cose) {
  if (!(cose instanceof Map)) throw new WebAuthnError("chave COSE inválida");
  const kty = cose.get(1);
  const alg = cose.get(3);
  if (kty === 2 && alg === ALG_ES256) {
    const crv = cose.get(-1), x = cose.get(-2), y = cose.get(-3);
    if (crv !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
      throw new WebAuthnError("chave EC inválida");
    }
    return { alg, jwk: { kty: "EC", crv: "P-256", x: bytesToB64url(x), y: bytesToB64url(y) } };
  }
  if (kty === 3 && alg === ALG_RS256) {
    const n = cose.get(-1), e = cose.get(-2);
    if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array) || n.length < 256) throw new WebAuthnError("chave RSA inválida");
    return { alg, jwk: { kty: "RSA", n: bytesToB64url(n), e: bytesToB64url(e) } };
  }
  throw new WebAuthnError("algoritmo de chave não suportado");
}

// ==================== Verificações ====================

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// Lê o clientDataJSON e devolve o objeto + o desafio, sem validar (para achar o desafio no banco).
export function readClientData(clientDataB64) {
  const raw = b64urlToBytes(clientDataB64);
  if (raw.length > 4096) throw new WebAuthnError("clientDataJSON grande demais");
  let data;
  try { data = JSON.parse(new TextDecoder().decode(raw)); } catch { throw new WebAuthnError("clientDataJSON inválido"); }
  if (!data || typeof data.challenge !== "string" || data.challenge.length > 200) throw new WebAuthnError("clientDataJSON sem desafio");
  return { raw, data };
}

function checkClientData(data, type, expected) {
  if (data.type !== type) throw new WebAuthnError("tipo de operação inválido");
  if (data.challenge !== expected.challenge) throw new WebAuthnError("desafio não confere");
  if (data.origin !== expected.origin) throw new WebAuthnError("origem não confere");
  if (data.crossOrigin === true) throw new WebAuthnError("chamada de outra origem");
}

async function checkAuthData(auth, expected) {
  if (!equalBytes(auth.rpIdHash, await sha256(new TextEncoder().encode(expected.rpId)))) {
    throw new WebAuthnError("site da passkey não confere");
  }
  if (!(auth.flags & FLAG_UP)) throw new WebAuthnError("usuário não presente");
  if (!(auth.flags & FLAG_UV)) throw new WebAuthnError("Face ID / código não confirmado");
}

// expected = { challenge, origin, rpId }
export async function verifyRegistration({ clientDataJSON, attestationObject }, expected) {
  const { data } = readClientData(clientDataJSON);
  checkClientData(data, "webauthn.create", expected);

  const att = decodeCbor(b64urlToBytes(attestationObject)).value;
  if (!(att instanceof Map) || !(att.get("authData") instanceof Uint8Array)) throw new WebAuthnError("attestationObject inválido");
  const auth = parseAuthData(att.get("authData"));
  await checkAuthData(auth, expected);
  if (!auth.credentialId || !auth.cosePublicKey) throw new WebAuthnError("passkey sem chave pública");

  const { alg, jwk } = coseToJwk(auth.cosePublicKey);
  await importKey(jwk, alg); // garante que a chave é utilizável antes de gravar
  return {
    credentialId: bytesToB64url(auth.credentialId),
    alg,
    jwk,
    signCount: auth.signCount,
    backedUp: !!(auth.flags & FLAG_BS),
  };
}

// expected = { challenge, origin, rpId }; stored = { alg, jwk, signCount }
export async function verifyAssertion({ clientDataJSON, authenticatorData, signature }, expected, stored) {
  const { raw: clientRaw, data } = readClientData(clientDataJSON);
  checkClientData(data, "webauthn.get", expected);

  const authBytes = b64urlToBytes(authenticatorData);
  const auth = parseAuthData(authBytes);
  await checkAuthData(auth, expected);

  const signed = new Uint8Array(authBytes.length + 32);
  signed.set(authBytes, 0);
  signed.set(await sha256(clientRaw), authBytes.length);

  const key = await importKey(stored.jwk, stored.alg);
  let sig = b64urlToBytes(signature);
  let algo;
  if (stored.alg === ALG_ES256) {
    sig = derToRawEcdsa(sig);
    algo = { name: "ECDSA", hash: "SHA-256" };
  } else {
    algo = { name: "RSASSA-PKCS1-v1_5" };
  }
  if (!(await crypto.subtle.verify(algo, key, sig, signed))) throw new WebAuthnError("assinatura inválida");

  // Contador: passkeys do iCloud usam sempre 0. Se o autenticador usa contador, ele precisa subir.
  if ((auth.signCount > 0 || stored.signCount > 0) && auth.signCount <= stored.signCount) {
    throw new WebAuthnError("contador da passkey voltou (possível cópia)");
  }
  return { signCount: auth.signCount };
}

function importKey(jwk, alg) {
  if (alg === ALG_ES256) {
    return crypto.subtle.importKey("jwk", { ...jwk, ext: true }, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  }
  if (alg === ALG_RS256) {
    return crypto.subtle.importKey("jwk", { ...jwk, ext: true }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  }
  throw new WebAuthnError("algoritmo não suportado");
}

// Assinatura ECDSA em DER (formato do WebAuthn) -> r||s com 32 bytes cada (formato do WebCrypto)
export function derToRawEcdsa(der) {
  let pos = 0;
  const fail = () => { throw new WebAuthnError("assinatura mal formada"); };
  if (der[pos++] !== 0x30) fail();
  let seqLen = der[pos++];
  if (seqLen & 0x80) { if (seqLen !== 0x81) fail(); seqLen = der[pos++]; }
  if (pos + seqLen !== der.length) fail();
  const readInt = () => {
    if (der[pos++] !== 0x02) fail();
    const len = der[pos++];
    if (len < 1 || len > 33 || pos + len > der.length) fail();
    let v = der.subarray(pos, pos + len);
    pos += len;
    while (v.length > 32 && v[0] === 0) v = v.subarray(1);
    if (v.length > 32) fail();
    const out = new Uint8Array(32);
    out.set(v, 32 - v.length);
    return out;
  };
  const r = readInt();
  const s = readInt();
  if (pos !== der.length) fail();
  const raw = new Uint8Array(64);
  raw.set(r, 0);
  raw.set(s, 32);
  return raw;
}
