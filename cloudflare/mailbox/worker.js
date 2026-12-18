// mail-to-server: Cloudflare Email Worker + code inbox UI + pull API.
//
// Inbound mail (@example.com catch-all -> this Worker) is stored in D1
// (binding DB -> database "mail-inbox", table inbox). The inbox is shown
// on Cloudflare itself (password-protected English UI at /inbox) so codes
// are readable without running the local Linux VM. The VM poller can still
// GET /pull + POST /ack later to archive locally; ack only marks a message
// synced, the Cloudflare copy stays until retention/manual delete.
//
// Retention: messages older than 7 days are deleted and at most the newest
// 2000 messages are kept (cleanup runs on email arrival and on list).
// No forwarding anywhere. No npm dependencies; pure JS MIME parsing.
//
// Auth:
// - Poller: Authorization: Bearer <pull_secret>; only its SHA-256 hex
//   hash is embedded below. Robots use the separate Code Finder Worker;
//   this mailbox has no robot/AI API.
// - UI: password login; only the SHA-256 hex hash of the UI password is
//   embedded below. The placeholder hash must be substituted before
//   deploy (see README.md). Until then login always fails.
const PULL_TOKEN_SHA256 = "REPLACE_WITH_PULL_TOKEN_SHA256_HEX";
const UI_PASSWORD_SHA256 = "REPLACE_WITH_SHA256_HEX";

const MAX_STORE_BYTES = 1400000; // raw cap so base64 stays under D1 2MB row limit
const MAX_PULL_LIMIT = 500;
const RETENTION_DAYS = 7;
const RETENTION_MAX_MESSAGES = 2000;
const SESSION_DAYS = 7;
const SESSION_COOKIE = "mail_session";
const LOGIN_MAX_ATTEMPTS = 10;
const LOGIN_WINDOW_SECONDS = 600;

// ---------------------------------------------------------------- utilities

function bytesToB64(buf) {
  const bytes = new Uint8Array(buf);
  let bin = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return btoa(bin);
}

function b64ToBytes(b64) {
  const bin = atob(String(b64 || "").replace(/\s+/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function bytesToBinary(bytes) {
  let bin = "";
  const CHUNK = 0x8000;
  for (let i = 0; i < bytes.length; i += CHUNK) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
  }
  return bin;
}

function binaryToBytes(bin) {
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i) & 0xff;
  return bytes;
}

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const SECURITY_HEADERS = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; " +
    "connect-src 'self'; img-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
};

function json(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...SECURITY_HEADERS, ...extraHeaders },
  });
}

function html(body, status = 200, extraHeaders = {}) {
  return new Response(body, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8", ...SECURITY_HEADERS, ...extraHeaders },
  });
}

function nowSeconds() {
  return Math.floor(Date.now() / 1000);
}

function approxRawBytes(rawB64) {
  const len = String(rawB64 || "").length;
  return Math.floor((len * 3) / 4);
}

// ------------------------------------------------------------------- schema

let schemaPromise = null;
function ensureSchema(env) {
  if (!schemaPromise) {
    schemaPromise = env.DB.batch([
      env.DB.prepare(
        "CREATE TABLE IF NOT EXISTS synced (id TEXT PRIMARY KEY, synced_at INTEGER NOT NULL)"
      ),
      env.DB.prepare(
        "CREATE TABLE IF NOT EXISTS message_state (id TEXT PRIMARY KEY, read_at INTEGER, starred INTEGER NOT NULL DEFAULT 0)"
      ),
    ])
      .catch((err) => {
        schemaPromise = null;
        throw err;
      });
  }
  return schemaPromise;
}

async function deleteIds(env, ids) {
  let deleted = 0;
  for (let i = 0; i < ids.length; i += 90) {
    const chunk = ids.slice(i, i + 90);
    const statements = [];
    for (const id of chunk) {
      statements.push(env.DB.prepare("DELETE FROM inbox WHERE id = ?").bind(id));
      statements.push(env.DB.prepare("DELETE FROM synced WHERE id = ?").bind(id));
      statements.push(env.DB.prepare("DELETE FROM message_state WHERE id = ?").bind(id));
    }
    const results = await env.DB.batch(statements);
    for (let j = 0; j < results.length; j += 3) {
      deleted += (results[j] && results[j].meta && results[j].meta.changes) || 0;
    }
  }
  return deleted;
}

async function retentionCleanup(env) {
  await ensureSchema(env);
  const cutoff = nowSeconds() - RETENTION_DAYS * 86400;
  let deleted = 0;
  const old = await env.DB.prepare("DELETE FROM inbox WHERE received_at < ?").bind(cutoff).run();
  deleted += (old && old.meta && old.meta.changes) || 0;
  const countRow = await env.DB.prepare("SELECT COUNT(*) AS c FROM inbox").first();
  const count = (countRow && countRow.c) || 0;
  const excess = count - RETENTION_MAX_MESSAGES;
  if (excess > 0) {
    const { results } = await env.DB.prepare(
      "SELECT id FROM inbox ORDER BY received_at ASC, id ASC LIMIT ?"
    )
      .bind(excess)
      .all();
    deleted += await deleteIds(env, (results || []).map((r) => r.id));
  }
  await env.DB.prepare("DELETE FROM synced WHERE id NOT IN (SELECT id FROM inbox)").run();
  await env.DB.prepare("DELETE FROM message_state WHERE id NOT IN (SELECT id FROM inbox)").run();
  return deleted;
}

// --------------------------------------------------------------------- auth

function bearerToken(request) {
  const header = request.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ")) return "";
  return header.slice(7).trim();
}

async function bearerAuthorized(request) {
  const token = bearerToken(request);
  if (!token || token.length > 512) return false;
  return timingSafeEqual(await sha256Hex(token), PULL_TOKEN_SHA256);
}


async function hmacHex(message) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode("mail-inbox-session:" + UI_PASSWORD_SHA256),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function makeSessionCookie() {
  const expiry = nowSeconds() + SESSION_DAYS * 86400;
  const value = expiry + "." + (await hmacHex("session:" + expiry));
  return (
    SESSION_COOKIE + "=" + value +
    "; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=" + SESSION_DAYS * 86400
  );
}

function clearSessionCookie() {
  return SESSION_COOKIE + "=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0";
}

async function sessionAuthorized(request) {
  const cookie = request.headers.get("Cookie") || "";
  let value = "";
  for (const part of cookie.split(";")) {
    const eq = part.indexOf("=");
    if (eq > 0 && part.slice(0, eq).trim() === SESSION_COOKIE) {
      value = part.slice(eq + 1).trim();
    }
  }
  const dot = value.indexOf(".");
  if (dot <= 0) return false;
  const expiry = parseInt(value.slice(0, dot), 10);
  if (!Number.isFinite(expiry) || expiry < nowSeconds()) return false;
  const expected = await hmacHex("session:" + expiry);
  return timingSafeEqual(value.slice(dot + 1), expected);
}

// Simple per-isolate login rate limit. Limitation: counters live in one
// Worker isolate's memory, so they reset on isolate restart and are not
// shared across Cloudflare locations. It slows casual guessing only; the
// real protection is a long random UI password.
const loginAttempts = new Map();
function pruneAttempts(map, now) {
  if (map.size <= 10000) return;
  for (const [key, rec] of map) if (rec.reset <= now) map.delete(key);
  // Still huge (all unexpired): drop oldest-inserted entries.
  while (map.size > 10000) map.delete(map.keys().next().value);
}
function loginRateLimited(ip) {
  const now = nowSeconds();
  pruneAttempts(loginAttempts, now);
  const rec = loginAttempts.get(ip);
  if (!rec || rec.reset <= now) {
    loginAttempts.set(ip, { count: 0, reset: now + LOGIN_WINDOW_SECONDS });
    return false;
  }
  return rec.count >= LOGIN_MAX_ATTEMPTS;
}
function loginFailed(ip) {
  const now = nowSeconds();
  const rec = loginAttempts.get(ip);
  if (!rec || rec.reset <= now) {
    loginAttempts.set(ip, { count: 1, reset: now + LOGIN_WINDOW_SECONDS });
  } else {
    rec.count += 1;
  }
}

function clientIp(request) {
  // Only cf-connecting-ip is set by Cloudflare itself. x-forwarded-for is
  // client-spoofable, so trusting it would let an attacker rotate fake IPs
  // and bypass the login rate limit.
  return request.headers.get("cf-connecting-ip") || "unknown";
}

// -------------------------------------------------------------- MIME parsing

function decodeBytes(bytes, charset) {
  const cs = String(charset || "utf-8").trim().toLowerCase() || "utf-8";
  try {
    return new TextDecoder(cs).decode(bytes);
  } catch {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      return bytesToBinary(bytes); // latin1 fallback
    }
  }
}

function splitHeadBody(binary) {
  let idx = binary.indexOf("\r\n\r\n");
  if (idx >= 0) return [binary.slice(0, idx), binary.slice(idx + 4)];
  idx = binary.indexOf("\n\n");
  if (idx >= 0) return [binary.slice(0, idx), binary.slice(idx + 2)];
  return [binary, ""];
}

function parseHeaders(headBinary) {
  const headers = new Map();
  const lines = headBinary.split(/\r\n|\n/);
  let current = null;
  for (const line of lines) {
    if (/^[ \t]/.test(line) && current) {
      const arr = headers.get(current);
      arr[arr.length - 1] += " " + line.trim();
      continue;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    current = line.slice(0, colon).trim().toLowerCase();
    const value = line.slice(colon + 1).trim();
    if (!headers.has(current)) headers.set(current, []);
    headers.get(current).push(value);
  }
  return headers;
}

function headerValue(headers, name) {
  const arr = headers.get(name);
  return arr && arr.length ? arr[0] : "";
}

function decodeQuotedPrintableToBytes(text) {
  const clean = String(text).replace(/=\r\n/g, "").replace(/=\n/g, "");
  const out = [];
  for (let i = 0; i < clean.length; i++) {
    if (clean[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(clean.slice(i + 1, i + 3))) {
      out.push(parseInt(clean.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      out.push(clean.charCodeAt(i) & 0xff);
    }
  }
  return new Uint8Array(out);
}

function decodeEncodedWords(value) {
  // Adjacent encoded-words separated only by whitespace join without space.
  const joined = String(value).replace(/(\?=)[ \t]+(=\?)/g, "$1$2");
  return joined.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (match, charset, enc, data) => {
    try {
      let bytes;
      if (enc.toLowerCase() === "b") {
        bytes = b64ToBytes(data);
      } else {
        bytes = decodeQuotedPrintableToBytes(data.replace(/_/g, " "));
      }
      return decodeBytes(bytes, charset);
    } catch {
      return match;
    }
  });
}

function decodeHeaderText(value) {
  if (!value) return "";
  const decoded = decodeEncodedWords(value);
  // Raw (non-encoded) UTF-8 header bytes arrive as latin1 binary here.
  if (/[\u0080-\u00ff]/.test(decoded)) {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(binaryToBytes(decoded));
    } catch {
      return decoded;
    }
  }
  return decoded;
}

function parseContentType(value) {
  const parts = String(value || "").split(";");
  const type = (parts[0] || "text/plain").trim().toLowerCase() || "text/plain";
  const params = {};
  for (const part of parts.slice(1)) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    let val = part.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) val = val.slice(1, -1);
    params[key] = val;
  }
  return { type, params };
}

function decodeTransfer(bodyBinary, encoding) {
  const enc = String(encoding || "").trim().toLowerCase();
  if (enc === "base64") {
    try {
      return b64ToBytes(bodyBinary);
    } catch {
      return binaryToBytes(bodyBinary);
    }
  }
  if (enc === "quoted-printable") return decodeQuotedPrintableToBytes(bodyBinary);
  return binaryToBytes(bodyBinary);
}

function htmlToText(htmlText) {
  let text = String(htmlText);
  text = text.replace(/<script[\s\S]*?<\/script>/gi, " ");
  text = text.replace(/<style[\s\S]*?<\/style>/gi, " ");
  // Links are stripped on purpose: verification links must not be
  // clickable/copyable from this mailbox; only the label text remains.
  text = text.replace(/<br\s*\/?>/gi, "\n");
  text = text.replace(/<\/(p|div|li|tr|h[1-6]|table)>/gi, "\n");
  text = text.replace(/<[^>]+>/g, " ");
  text = text
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (m, n) => {
      const code = parseInt(n, 10);
      return code > 0 && code < 0x110000 ? String.fromCodePoint(code) : m;
    })
    .replace(/&#x([0-9a-f]+);/gi, (m, n) => {
      const code = parseInt(n, 16);
      return code > 0 && code < 0x110000 ? String.fromCodePoint(code) : m;
    });
  return text.replace(/[ \t]+/g, " ").replace(/\n{3,}/g, "\n\n").trim();
}

function dispositionParams(value) {
  const parts = String(value || "").split(";");
  const params = {};
  for (const part of parts.slice(1)) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim().toLowerCase();
    let val = part.slice(eq + 1).trim();
    if (val.startsWith('"') && val.endsWith('"') && val.length >= 2) val = val.slice(1, -1);
    params[key] = val;
  }
  return params;
}

function attachmentFilename(headers, params) {
  const disp = dispositionParams(headerValue(headers, "content-disposition"));
  let name = disp.filename || params.name || "";
  const star = disp["filename*"] || "";
  if (star) {
    const m = star.match(/^([^']*)'[^']*'(.*)$/);
    if (m) {
      try {
        name = decodeBytes(binaryToBytes(decodeURIComponent(m[2])), m[1] || "utf-8");
      } catch { /* keep plain filename */ }
    }
  }
  return decodeHeaderText(name).trim();
}

function entityText(headers, bodyBinary, out, depth = 0) {
  const { type, params } = parseContentType(headerValue(headers, "content-type"));
  const disposition = headerValue(headers, "content-disposition").toLowerCase();
  const filename = attachmentFilename(headers, params);
  if (disposition.startsWith("attachment") || (filename && type !== "text/plain" && type !== "text/html")) {
    if (out.attachments.length >= 50) return;
    if (out.skipAttachmentBytes) {
      // List/code views only need count+metadata; decoding every attachment
      // of every message is wasted CPU/memory. Size is approximate here.
      out.attachments.push({
        filename: filename || "attachment",
        content_type: type,
        size: Math.floor(bodyBinary.length * 0.75),
        bytes: new Uint8Array(0),
      });
      return;
    }
    const bytes = decodeTransfer(bodyBinary, headerValue(headers, "content-transfer-encoding"));
    out.attachments.push({
      filename: filename || "attachment",
      content_type: type,
      size: bytes.length,
      bytes,
    });
    return;
  }
  if (type.startsWith("multipart/") && params.boundary && depth < 10) {
    const boundary = "--" + params.boundary;
    const segments = bodyBinary.split(boundary);
    for (const segment of segments.slice(1)) {
      if (segment.startsWith("--")) break;
      const part = segment.replace(/^\r\n/, "").replace(/^\n/, "");
      const [partHead, partBody] = splitHeadBody(part);
      if (out.plain.length + out.html.length + out.attachments.length >= 100) break;
      entityText(parseHeaders(partHead), partBody.replace(/\r\n$/, "").replace(/\n$/, ""), out, depth + 1);
    }
    return;
  }
  const bytes = decodeTransfer(bodyBinary, headerValue(headers, "content-transfer-encoding"));
  if (type === "text/plain") {
    out.plain.push(decodeBytes(bytes, params.charset));
  } else if (type === "text/html") {
    out.html.push(decodeBytes(bytes, params.charset));
  }
}

function parseMessage(rawB64, opts = {}) {
  let subject = "";
  let text = "";
  let attachments = [];
  try {
    const binary = bytesToBinary(b64ToBytes(rawB64));
    const [head, body] = splitHeadBody(binary);
    const headers = parseHeaders(head);
    subject = decodeHeaderText(headerValue(headers, "subject")).trim();
    const out = { plain: [], html: [], attachments: [], skipAttachmentBytes: !!opts.skipAttachmentBytes };
    entityText(headers, body, out);
    text = out.plain.join("\n").trim();
    if (!text && out.html.length) text = htmlToText(out.html.join("\n"));
    attachments = out.attachments;
  } catch (err) {
    console.error("mail-inbox parse failed:", err && err.message ? err.message : err);
  }
  return { subject, text, code: extractCode(subject, text), attachments };
}

// ----------------------------------------------------------- code extraction

const CODE_KEYWORDS =
  /verification|verify|passcode|one[- ]time|otp|code|کد|تأیید|تایید|رمز یکبار|رمز عبور موقت/gi;

function keywordDistances(text) {
  const positions = [];
  CODE_KEYWORDS.lastIndex = 0;
  let m;
  while ((m = CODE_KEYWORDS.exec(text)) !== null) {
    positions.push([m.index, m.index + m[0].length]);
    if (m[0].length === 0) CODE_KEYWORDS.lastIndex++;
  }
  return positions;
}

function extractCode(subject, body) {
  const sources = [
    { text: String(subject || "").slice(0, 2000), bonus: 40, isSubject: true },
    { text: String(body || "").slice(0, 100000), bonus: 0, isSubject: false },
  ];
  const candidates = [];
  const patterns = [
    { re: /\b\d{3}[ -]\d{3}\b/g, kind: "digits", normalize: (s) => s.replace(/\D/g, "") },
    { re: /\b[A-Za-z0-9]{3,5}-[A-Za-z0-9]{3,5}\b/g, kind: "hyphen", normalize: (s) => s },
    { re: /\b\d{4,8}\b/g, kind: "digits", normalize: (s) => s },
    {
      re: /\b(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{4,10}\b/g,
      kind: "alnum",
      normalize: (s) => s,
    },
  ];
  for (const source of sources) {
    const keywords = keywordDistances(source.text);
    for (const pattern of patterns) {
      pattern.re.lastIndex = 0;
      let m;
      while ((m = pattern.re.exec(source.text)) !== null) {
        const raw = m[0];
        const start = m.index;
        const end = start + raw.length;
        const before = source.text.slice(Math.max(0, start - 2), start);
        const after = source.text.slice(end, end + 2);
        // Part of a date, time, decimal, URL, email or amount: skip.
        if (/\d[/:.\-]$/.test(before) && pattern.kind === "digits") continue;
        if (/^[/:.\-]\d/.test(after) && pattern.kind === "digits") continue;
        if (/[@/]/.test(before) || /^[@/]/.test(after)) continue;
        if (/[$€£]$/.test(before.trim()) || /^\s*%/.test(after)) continue;
        let distance = Infinity;
        for (const [ks, ke] of keywords) {
          const d = start >= ke ? start - ke : ks >= end ? ks - end : 0;
          if (d < distance) distance = d;
        }
        const value = pattern.normalize(raw);
        const isYear = /^\d{4}$/.test(value) && +value >= 1900 && +value <= 2099;
        if (isYear && distance > 12) continue;
        let score = source.bonus;
        if (distance <= 12) score += 100;
        else if (distance <= 40) score += 80;
        else if (distance <= 100) score += 55;
        else if (distance <= 200) score += 25;
        if (/^\d{6}$/.test(value)) score += 15;
        else if (/^\d{4}$/.test(value) || /^\d{8}$/.test(value)) score += 5;
        if (pattern.kind === "alnum" && distance > 100) continue;
        if (pattern.kind === "hyphen" && distance > 100) continue;
        candidates.push({ value, score, distance, isSubject: source.isSubject, start });
      }
    }
  }
  if (!candidates.length) return null;
  candidates.sort((a, b) => b.score - a.score || a.start - b.start);
  const best = candidates[0];
  // Accept only with keyword support, or a standalone 6-digit code in subject.
  if (best.distance <= 200) return best.value;
  if (best.isSubject && /^\d{6}$/.test(best.value)) return best.value;
  return null;
}

// ------------------------------------------------------------------ webmail UI

const UI_CSS = `
:root{--bg:#f4f5f7;--card:#ffffff;--text:#171a21;--muted:#68707d;--border:#e2e5ea;
--accent:#2563eb;--accent-text:#ffffff;--danger:#dc2626;--code-bg:#eef4ff;--input:#ffffff}
@media (prefers-color-scheme:dark){:root{--bg:#101318;--card:#1a1f27;--text:#e8ebf0;
--muted:#9aa3b2;--border:#2a313d;--accent:#3b82f6;--danger:#f87171;--code-bg:#16233d;--input:#12161d}}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
background:var(--bg);color:var(--text);line-height:1.45}
.wrap{max-width:860px;margin:0 auto;padding:20px 16px 48px}
header.top{display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between;margin-bottom:6px}
h1{font-size:24px;margin:0;letter-spacing:-.02em}.sub{color:var(--muted);font-size:13px;margin:2px 0 14px}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}
.toolbar input[type=search]{flex:1 1 200px}.toolbar select{flex:0 1 220px}
input,select,textarea{font:inherit;color:var(--text);background:var(--input);border:1px solid var(--border);
border-radius:10px;padding:9px 12px;outline:none}input:focus,select:focus,textarea:focus{border-color:var(--accent)}
button{font:inherit;cursor:pointer;border:1px solid var(--border);background:var(--card);color:var(--text);
border-radius:10px;padding:8px 14px}button:hover{border-color:var(--accent)}
button.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-text)}
button.danger{color:var(--danger)}button.small{padding:5px 10px;font-size:13px;border-radius:8px}
button.on{background:var(--accent);color:var(--accent-text);border-color:var(--accent)}
.notice{background:var(--code-bg);border:1px solid var(--border);border-radius:12px;padding:10px 14px;
font-size:14px;margin:12px 0;display:none}
.card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:14px 16px;margin:10px 0;
box-shadow:0 1px 2px rgba(0,0,0,.04)}
.card.unread{border-left:4px solid var(--accent)}
.row{display:flex;gap:10px;align-items:flex-start;justify-content:space-between}
.sender{font-weight:600;word-break:break-all}.subject{font-weight:600;margin:2px 0;word-break:break-word}
.meta{color:var(--muted);font-size:13px;word-break:break-all}
.star{background:none;border:none;font-size:20px;padding:0 2px;color:var(--muted);line-height:1}
.star.on{color:#f59e0b;background:none;border:none}
.codebox{display:flex;flex-wrap:wrap;gap:10px;align-items:center;background:var(--code-bg);
border-radius:12px;padding:10px 14px;margin-top:10px}
.code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:.08em}
.actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:10px}
.empty{text-align:center;color:var(--muted);padding:48px 0}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.5);display:none;align-items:flex-start;
justify-content:center;overflow:auto;padding:24px 12px;z-index:10}
.modal.open{display:flex}.sheet{background:var(--card);border-radius:18px;max-width:760px;width:100%;
padding:20px;box-shadow:0 12px 40px rgba(0,0,0,.25)}
.sheet h2{margin:0 0 6px;font-size:20px;word-break:break-word}
pre.body{white-space:pre-wrap;word-break:break-word;font:inherit;background:var(--bg);
border:1px solid var(--border);border-radius:12px;padding:14px;max-height:50vh;overflow:auto}
form.compose{display:grid;gap:10px}form.compose textarea{min-height:180px;resize:vertical}
label{font-size:13px;color:var(--muted);display:grid;gap:4px}
.login{max-width:380px;margin:12vh auto;background:var(--card);border:1px solid var(--border);
border-radius:18px;padding:28px 24px;box-shadow:0 8px 30px rgba(0,0,0,.08)}
.login form{display:grid;gap:12px;margin-top:16px}.err{color:var(--danger);font-size:14px;min-height:20px}
.att{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:6px 0}
@media (max-width:560px){.code{font-size:24px}h1{font-size:21px}}
`;

function loginPage() {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mail Inbox — Sign in</title><style>${UI_CSS}</style></head>
<body><div class="login"><h1>Mail Inbox</h1>
<p class="sub">Enter the inbox password to continue.</p>
<form id="f"><label>Password<input id="pw" type="password" autocomplete="current-password" required autofocus></label>
<div class="err" id="err"></div><button class="primary" type="submit">Sign in</button></form></div>
<script>
document.getElementById('f').addEventListener('submit', async function (e) {
  e.preventDefault();
  var err = document.getElementById('err'); err.textContent = '';
  try {
    var res = await fetch('/login', { method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
      body: JSON.stringify({ password: document.getElementById('pw').value }) });
    if (res.ok) { location.href = '/inbox'; return; }
    err.textContent = res.status === 429 ? 'Too many attempts. Wait a few minutes.' : 'Wrong password.';
  } catch (x) { err.textContent = 'Network error. Try again.'; }
});
</script></body></html>`;
}

function inboxPage() {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mail Inbox</title><style>${UI_CSS}</style></head>
<body><div class="wrap">
<header class="top"><h1>Mail Inbox</h1>
<div class="actions" style="margin:0">
<button id="composeBtn" class="primary">Compose</button>
<button id="refreshBtn">Refresh</button>
<button id="deleteAllBtn" class="danger">Delete all</button>
<button id="logoutBtn">Log out</button></div></header>
<p class="sub" id="stats">Loading…</p>
<div class="notice" id="sendNotice">Sending is not enabled yet. You can receive and read mail here; sending will work once Email Sending is enabled on the account.</div>
<div class="toolbar">
<input type="search" id="q" placeholder="Search sender, recipient, subject, body or code">
<select id="toFilter"><option value="">All addresses</option></select>
<button id="unreadBtn" class="small">Unread</button>
<button id="starredBtn" class="small">Starred</button>
</div>
<div id="list"></div>
</div>

<div class="modal" id="viewModal"><div class="sheet">
<div class="row"><h2 id="vSubject"></h2><button id="vClose" class="small">Close</button></div>
<p class="meta" id="vMeta"></p>
<div class="codebox" id="vCodeBox" style="display:none"><span class="code" id="vCode"></span>
<button id="vCopy" class="primary small">Copy &amp; delete</button></div>
<div id="vAtts"></div>
<pre class="body" id="vBody"></pre>
<div class="actions"><button id="vReply">Reply</button>
<button id="vDelete" class="danger">Delete</button></div>
</div></div>

<div class="modal" id="composeModal"><div class="sheet">
<div class="row"><h2>New message</h2><button id="cClose" class="small">Close</button></div>
<form class="compose" id="composeForm">
<label>From<input id="cFrom" value="mailbox@example.com" required></label>
<label>To<input id="cTo" type="email" required></label>
<label>Subject<input id="cSubject"></label>
<label>Message<textarea id="cBody"></textarea></label>
<div class="err" id="cErr"></div>
<div class="actions"><button class="primary" type="submit">Send</button></div>
</form></div></div>

<script>
var state = { messages: [], unread: false, starred: false, current: null };
function el(tag, cls, text) {
  var n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}
function fmtTime(ts) {
  try {
    return new Intl.DateTimeFormat('en-GB', { timeZone: 'Asia/Tehran', day: '2-digit',
      month: 'short', hour: '2-digit', minute: '2-digit' }).format(new Date(ts * 1000));
  } catch (e) { return new Date(ts * 1000).toLocaleString(); }
}
function fmtSize(bytes) {
  if (bytes < 1024) return bytes + ' B';
  if (bytes < 1024 * 1024) return Math.round(bytes / 102.4) / 10 + ' KB';
  return Math.round(bytes / 104857.6) / 10 + ' MB';
}
async function api(path, opts) {
  opts = opts || {};
  opts.headers = Object.assign({ 'X-Requested-With': 'fetch' }, opts.headers || {});
  var res = await fetch(path, opts);
  if (res.status === 401) { location.href = '/inbox'; throw new Error('unauthorized'); }
  return res;
}
async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch (e) {}
  var ta = document.createElement('textarea');
  ta.value = text; document.body.appendChild(ta); ta.select();
  var ok = false;
  try { ok = document.execCommand('copy'); } catch (e) {}
  ta.remove(); return ok;
}
async function deleteMessage(id) {
  await api('/api/messages/' + encodeURIComponent(id), { method: 'DELETE' });
}
function render() {
  var list = document.getElementById('list');
  list.textContent = '';
  if (!state.messages.length) {
    list.appendChild(el('div', 'empty', 'No messages. New mail will appear here automatically.'));
    return;
  }
  state.messages.forEach(function (m) {
    var card = el('div', 'card' + (m.read ? '' : ' unread'));
    var row = el('div', 'row');
    var left = el('div');
    left.appendChild(el('div', 'sender', m.sender || '(unknown sender)'));
    left.appendChild(el('div', 'subject', m.subject || '(no subject)'));
    var meta = 'To ' + m.recipient + ' · ' + fmtTime(m.received_at) + ' · ' + fmtSize(m.size_bytes);
    if (m.attachment_count) meta += ' · ' + m.attachment_count + ' attachment' + (m.attachment_count > 1 ? 's' : '');
    left.appendChild(el('div', 'meta', meta));
    var star = el('button', 'star' + (m.starred ? ' on' : ''), m.starred ? '★' : '☆');
    star.title = m.starred ? 'Unstar' : 'Star';
    star.addEventListener('click', async function () {
      await api('/api/messages/' + encodeURIComponent(m.id) + '/star', { method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ starred: !m.starred }) });
      load();
    });
    row.appendChild(left); row.appendChild(star); card.appendChild(row);
    if (m.code) {
      var box = el('div', 'codebox');
      box.appendChild(el('span', 'code', m.code));
      var copyBtn = el('button', 'primary small', 'Copy & delete');
      copyBtn.addEventListener('click', async function () {
        if (await copyText(m.code)) { await deleteMessage(m.id); load(); }
      });
      box.appendChild(copyBtn); card.appendChild(box);
    }
    var actions = el('div', 'actions');
    var openBtn = el('button', 'small', 'Open');
    openBtn.addEventListener('click', function () { openMessage(m.id); });
    var delBtn = el('button', 'small danger', 'Delete');
    delBtn.addEventListener('click', async function () { await deleteMessage(m.id); load(); });
    actions.appendChild(openBtn); actions.appendChild(delBtn);
    card.appendChild(actions);
    list.appendChild(card);
  });
}
async function load() {
  var params = new URLSearchParams({ limit: '100' });
  var q = document.getElementById('q').value.trim();
  var to = document.getElementById('toFilter').value;
  if (q) params.set('q', q);
  if (to) params.set('to', to);
  if (state.unread) params.set('unread', '1');
  if (state.starred) params.set('starred', '1');
  var res = await api('/api/messages?' + params.toString());
  if (!res.ok) return;
  var data = await res.json();
  state.messages = data.messages || [];
  document.getElementById('stats').textContent =
    data.total_count + ' message' + (data.total_count === 1 ? '' : 's') + ' · ' +
    fmtSize(data.total_size_bytes) + ' stored · auto-deletes after 7 days or beyond newest 2000';
  var select = document.getElementById('toFilter');
  var current = select.value;
  var seen = {};
  (data.recipients || []).forEach(function (r) { seen[r] = true; });
  select.textContent = '';
  var all = el('option', '', 'All addresses'); all.value = ''; select.appendChild(all);
  Object.keys(seen).sort().forEach(function (r) {
    var o = el('option', '', r); o.value = r; select.appendChild(o);
  });
  select.value = seen[current] ? current : '';
  render();
}
function renderBody(node, text) {
  // Plain text only, never linkified: verification links stay unclickable here.
  node.textContent = String(text);
}
async function openMessage(id) {
  var res = await api('/api/messages/' + encodeURIComponent(id));
  if (!res.ok) return;
  var m = await res.json();
  state.current = m;
  document.getElementById('vSubject').textContent = m.subject || '(no subject)';
  document.getElementById('vMeta').textContent =
    'From ' + m.sender + ' · To ' + m.recipient + ' · ' + fmtTime(m.received_at) + ' · ' + fmtSize(m.size_bytes);
  renderBody(document.getElementById('vBody'), m.text || '(empty message)');
  var box = document.getElementById('vCodeBox');
  if (m.code) { box.style.display = 'flex'; document.getElementById('vCode').textContent = m.code; }
  else box.style.display = 'none';
  var atts = document.getElementById('vAtts');
  atts.textContent = '';
  (m.attachments || []).forEach(function (a) {
    var row = el('div', 'att');
    row.appendChild(el('span', 'meta', 'Attachment: ' + a.filename + ' (' + a.content_type + ', ' + fmtSize(a.size) + ')'));
    var dl = el('a', '', 'Download');
    dl.href = '/api/messages/' + encodeURIComponent(m.id) + '/attachments/' + a.index;
    dl.setAttribute('download', '');
    row.appendChild(dl);
    atts.appendChild(row);
  });
  document.getElementById('viewModal').classList.add('open');
  load();
}
function closeModals() {
  document.getElementById('viewModal').classList.remove('open');
  document.getElementById('composeModal').classList.remove('open');
}
document.getElementById('vClose').addEventListener('click', closeModals);
document.getElementById('cClose').addEventListener('click', closeModals);
document.getElementById('vCopy').addEventListener('click', async function () {
  var m = state.current; if (!m || !m.code) return;
  if (await copyText(m.code)) { await deleteMessage(m.id); closeModals(); load(); }
});
document.getElementById('vDelete').addEventListener('click', async function () {
  if (!state.current) return;
  await deleteMessage(state.current.id); closeModals(); load();
});
document.getElementById('vReply').addEventListener('click', function () {
  var m = state.current; if (!m) return;
  document.getElementById('cFrom').value = m.recipient;
  document.getElementById('cTo').value = m.sender;
  document.getElementById('cSubject').value =
    /^re:/i.test(m.subject || '') ? m.subject : 'Re: ' + (m.subject || '');
  document.getElementById('cBody').value = '\\n\\n--- Original message ---\\n' + (m.text || '');
  closeModals();
  document.getElementById('composeModal').classList.add('open');
});
document.getElementById('composeBtn').addEventListener('click', function () {
  document.getElementById('composeModal').classList.add('open');
});
document.getElementById('composeForm').addEventListener('submit', async function (e) {
  e.preventDefault();
  var err = document.getElementById('cErr'); err.textContent = '';
  var res = await api('/api/send', { method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      from: document.getElementById('cFrom').value.trim(),
      to: document.getElementById('cTo').value.trim(),
      subject: document.getElementById('cSubject').value,
      text: document.getElementById('cBody').value }) });
  if (res.ok) { closeModals(); e.target.reset();
    document.getElementById('cFrom').value = 'mailbox@example.com'; return; }
  var data = {};
  try { data = await res.json(); } catch (x) {}
  err.textContent = data.error === 'sending_not_enabled'
    ? 'Sending is not enabled yet on this account.'
    : 'Could not send: ' + (data.error || res.status);
});
document.getElementById('refreshBtn').addEventListener('click', load);
document.getElementById('deleteAllBtn').addEventListener('click', async function () {
  if (!confirm('Delete ALL messages in this inbox?')) return;
  await api('/api/cleanup', { method: 'POST',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ all: true }) });
  load();
});
document.getElementById('logoutBtn').addEventListener('click', async function () {
  await api('/logout', { method: 'POST' });
  location.href = '/inbox';
});
var searchTimer = null;
document.getElementById('q').addEventListener('input', function () {
  clearTimeout(searchTimer); searchTimer = setTimeout(load, 300);
});
document.getElementById('toFilter').addEventListener('change', load);
document.getElementById('unreadBtn').addEventListener('click', function () {
  state.unread = !state.unread; this.classList.toggle('on', state.unread); load();
});
document.getElementById('starredBtn').addEventListener('click', function () {
  state.starred = !state.starred; this.classList.toggle('on', state.starred); load();
});
(async function init() {
  try {
    var res = await api('/api/config');
    if (res.ok) {
      var cfg = await res.json();
      if (!cfg.sending_enabled) document.getElementById('sendNotice').style.display = 'block';
    }
  } catch (e) {}
  load();
  setInterval(function () {
    if (!document.getElementById('viewModal').classList.contains('open') &&
        !document.getElementById('composeModal').classList.contains('open')) load();
  }, 15000);
})();
</script></body></html>`;
}

// -------------------------------------------------------------------- sending

const DOMAIN = "example.com";

function hasCRLF(value) {
  return /[\r\n]/.test(String(value || ""));
}

function encodeSubjectHeader(subject) {
  if (/^[\x20-\x7e]*$/.test(subject)) return subject;
  const b64 = bytesToB64(new TextEncoder().encode(subject).buffer);
  return "=?UTF-8?B?" + b64 + "?=";
}

function buildRawMime({ from, to, subject, text }) {
  const bodyB64 = bytesToB64(new TextEncoder().encode(text || "").buffer)
    .replace(/.{76}/g, "$&\r\n");
  const headers = [
    "From: " + from,
    "To: " + to,
    "Subject: " + encodeSubjectHeader(subject || ""),
    "Date: " + new Date().toUTCString(),
    "Message-ID: <" + crypto.randomUUID() + "@" + DOMAIN + ">",
    "MIME-Version: 1.0",
    'Content-Type: text/plain; charset="utf-8"',
    "Content-Transfer-Encoding: base64",
  ];
  return headers.join("\r\n") + "\r\n\r\n" + bodyB64 + "\r\n";
}

function validateSend(input) {
  const from = String((input && input.from) || "").trim();
  const to = String((input && input.to) || "").trim();
  const subject = String((input && input.subject) || "");
  const text = String((input && input.text) || "");
  if (hasCRLF(from) || hasCRLF(to) || hasCRLF(subject)) return { error: "invalid_header" };
  if (!new RegExp("^[A-Za-z0-9._%+-]+@" + DOMAIN.replace(".", "\\.") + "$", "i").test(from)) {
    return { error: "invalid_from" };
  }
  if (!/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(to)) return { error: "invalid_to" };
  if (subject.length > 200) return { error: "subject_too_long" };
  if (text.length > 50000) return { error: "body_too_long" };
  return { from, to, subject, text };
}

async function sendEmail(env, msg) {
  // Structured Email Sending binding form only. Do NOT import
  // "cloudflare:email" here: the dashboard editor bundler fails the whole
  // deploy resolving that module when no send_email binding exists yet
  // (observed 2026-12-17, generic deploy failure, production unchanged).
  // If the real binding rejects the message, the caller returns a generic
  // send_failed, never a fake success.
  await env.SEND_EMAIL.send({ from: msg.from, to: msg.to, subject: msg.subject, text: msg.text });
}

// --------------------------------------------------------------------- routes

function csrfOk(request) {
  return request.headers.get("X-Requested-With") === "fetch";
}

function validId(id) {
  return typeof id === "string" && /^[A-Za-z0-9-]{1,64}$/.test(id);
}

function clampLimit(raw, fallback, max) {
  const n = parseInt(raw || "", 10);
  if (!Number.isFinite(n) || n < 1) return fallback;
  return Math.min(n, max);
}

async function readJson(request, maxBytes = 131072) {
  try {
    const declared = parseInt(request.headers.get("content-length") || "", 10);
    if (Number.isFinite(declared) && declared > maxBytes) return null;
    const buf = await request.arrayBuffer();
    if (buf.byteLength > maxBytes) return null;
    return JSON.parse(new TextDecoder().decode(buf));
  } catch {
    return null;
  }
}

async function stateMap(env) {
  const { results } = await env.DB.prepare(
    "SELECT id, read_at, starred FROM message_state"
  ).all();
  const map = new Map();
  for (const row of results || []) map.set(row.id, row);
  return map;
}

function summarize(row, state) {
  const parsed = parseMessage(row.raw_b64, { skipAttachmentBytes: true });
  const st = state ? state.get(row.id) : null;
  return {
    id: row.id,
    recipient: row.recipient,
    sender: row.sender,
    subject: parsed.subject,
    code: parsed.code,
    received_at: row.received_at,
    size_bytes: approxRawBytes(row.raw_b64),
    read: !!(st && st.read_at),
    starred: !!(st && st.starred),
    attachment_count: parsed.attachments.length,
    _text: parsed.text,
  };
}

async function listMessages(env, url) {
  await retentionCleanup(env);
  const limit = clampLimit(url.searchParams.get("limit"), 100, 500);
  const q = (url.searchParams.get("q") || "").trim().toLowerCase().slice(0, 200);
  const to = (url.searchParams.get("to") || "").trim().toLowerCase().slice(0, 200);
  const starredOnly = url.searchParams.get("starred") === "1";
  const unreadOnly = url.searchParams.get("unread") === "1";
  const filtering = !!(q || to || starredOnly || unreadOnly);
  const fetchLimit = filtering ? RETENTION_MAX_MESSAGES : limit;
  const { results } = await env.DB.prepare(
    "SELECT id, recipient, sender, raw_b64, received_at FROM inbox ORDER BY received_at DESC, id DESC LIMIT ?"
  )
    .bind(fetchLimit)
    .all();
  const state = await stateMap(env);
  const recipients = [...new Set((results || []).map((r) => r.recipient))];
  let messages = (results || []).map((row) => summarize(row, state));
  if (to) messages = messages.filter((m) => m.recipient.toLowerCase() === to);
  if (starredOnly) messages = messages.filter((m) => m.starred);
  if (unreadOnly) messages = messages.filter((m) => !m.read);
  if (q) {
    messages = messages.filter((m) =>
      [m.sender, m.recipient, m.subject, m._text, m.code || ""]
        .join("\n")
        .toLowerCase()
        .includes(q)
    );
  }
  messages = messages.slice(0, limit).map(({ _text, ...rest }) => rest);
  const totals = await env.DB.prepare(
    "SELECT COUNT(*) AS c, COALESCE(SUM(LENGTH(raw_b64)), 0) AS bytes FROM inbox"
  ).first();
  return {
    messages,
    recipients,
    total_count: (totals && totals.c) || 0,
    total_size_bytes: Math.floor((((totals && totals.bytes) || 0) * 3) / 4),
  };
}

function safeDownloadFilename(name) {
  let base = String(name || "attachment").split(/[\\/]/).pop() || "attachment";
  base = base.replace(/[\r\n"]/g, "").replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "");
  if (!base) base = "attachment";
  return base.slice(0, 100);
}

export default {
  async email(message, env, ctx) {
    try {
      const raw = await new Response(message.raw).arrayBuffer();
      if (raw.byteLength > MAX_STORE_BYTES) {
        message.setReject("Temporary failure, please retry");
        return;
      }
      await ensureSchema(env);
      await env.DB.prepare(
        "INSERT INTO inbox (id, recipient, sender, raw_b64, received_at) VALUES (?, ?, ?, ?, ?)"
      )
        .bind(
          crypto.randomUUID(),
          message.to || "",
          message.from || "",
          bytesToB64(raw),
          nowSeconds()
        )
        .run();
    } catch (err) {
      console.error("mail-inbox store failed:", err && err.message ? err.message : err);
      message.setReject("Temporary failure, please retry");
      return;
    }
    try {
      await retentionCleanup(env);
    } catch (err) {
      console.error("mail-inbox cleanup failed:", err && err.message ? err.message : err);
    }
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === "GET" && path === "/health") return json({ ok: true });

    // Robot/AI API removed: robots use the separate Code Finder Worker.
    if (path === "/api/code" || path.startsWith("/api/v1/")) {
      return json({ error: "not found" }, 404);
    }

    // ---- poller pull/ack (Bearer) ----
    if (method === "GET" && path === "/pull") {
      if (!(await bearerAuthorized(request))) return json({ error: "unauthorized" }, 401);
      await ensureSchema(env);
      const limit = clampLimit(url.searchParams.get("limit"), 500, MAX_PULL_LIMIT);
      const { results } = await env.DB.prepare(
        "SELECT id, recipient, sender, raw_b64, received_at FROM inbox " +
          "WHERE id NOT IN (SELECT id FROM synced) ORDER BY received_at ASC, id ASC LIMIT ?"
      )
        .bind(limit)
        .all();
      return json(results || []);
    }

    if (method === "POST" && path === "/ack") {
      if (!(await bearerAuthorized(request))) return json({ error: "unauthorized" }, 401);
      const body = await readJson(request);
      const ids =
        body && Array.isArray(body.ids)
          ? body.ids.filter((x) => validId(x))
          : null;
      if (!ids || ids.length > 1000) return json({ error: "expected {ids:[...]}" }, 400);
      if (ids.length === 0) return json({ acked: 0, deleted: 0 });
      await ensureSchema(env);
      let acked = 0;
      const ts = nowSeconds();
      for (let i = 0; i < ids.length; i += 90) {
        const chunk = ids.slice(i, i + 90);
        const statements = chunk.map((id) =>
          env.DB.prepare("INSERT OR IGNORE INTO synced (id, synced_at) VALUES (?, ?)").bind(id, ts)
        );
        const results = await env.DB.batch(statements);
        for (const res of results) acked += (res && res.meta && res.meta.changes) || 0;
      }
      // "deleted" kept for poller compatibility: messages removed from the
      // pull queue. The inbox copy itself is NOT deleted here.
      return json({ acked, deleted: acked });
    }

    // ---- login/logout ----
    if (method === "POST" && path === "/login") {
      if (!csrfOk(request)) return json({ error: "forbidden" }, 403);
      const ip = clientIp(request);
      if (loginRateLimited(ip)) return json({ error: "too_many_attempts" }, 429);
      const body = await readJson(request, 4096);
      const password = body && typeof body.password === "string" ? body.password : "";
      const ok =
        password.length > 0 &&
        password.length <= 200 &&
        timingSafeEqual(await sha256Hex(password), UI_PASSWORD_SHA256);
      if (!ok) {
        loginFailed(ip);
        await new Promise((resolve) => setTimeout(resolve, 300));
        return json({ error: "invalid password" }, 401);
      }
      loginAttempts.delete(ip);
      return json({ ok: true }, 200, { "Set-Cookie": await makeSessionCookie() });
    }

    if (method === "POST" && path === "/logout") {
      if (!csrfOk(request)) return json({ error: "forbidden" }, 403);
      return json({ ok: true }, 200, { "Set-Cookie": clearSessionCookie() });
    }

    // ---- UI pages ----
    if (method === "GET" && (path === "/" || path === "/inbox")) {
      if (!(await sessionAuthorized(request))) return html(loginPage());
      return html(inboxPage());
    }

    // ---- session APIs ----
    const isApi = path.startsWith("/api/");
    if (isApi) {
      if (!(await sessionAuthorized(request))) return json({ error: "unauthorized" }, 401);
      const mutating = method !== "GET";
      if (mutating && !csrfOk(request)) return json({ error: "forbidden" }, 403);
      await ensureSchema(env);

      if (method === "GET" && path === "/api/config") {
        return json({ sending_enabled: !!env.SEND_EMAIL, domain: DOMAIN });
      }

      if (method === "GET" && path === "/api/messages") {
        return json(await listMessages(env, url));
      }

      if (method === "POST" && path === "/api/cleanup") {
        const body = (await readJson(request)) || {};
        if (body.all === true) {
          const countRow = await env.DB.prepare("SELECT COUNT(*) AS c FROM inbox").first();
          await env.DB.batch([
            env.DB.prepare("DELETE FROM inbox"),
            env.DB.prepare("DELETE FROM synced"),
            env.DB.prepare("DELETE FROM message_state"),
          ]);
          return json({ deleted: (countRow && countRow.c) || 0 });
        }
        return json({ deleted: await retentionCleanup(env) });
      }

      if (method === "POST" && path === "/api/send") {
        const body = await readJson(request);
        const msg = validateSend(body || {});
        if (msg.error) return json({ error: msg.error }, 400);
        if (!env.SEND_EMAIL) return json({ error: "sending_not_enabled" }, 501);
        try {
          await sendEmail(env, msg);
        } catch (err) {
          console.error("mail-inbox send failed:", err && err.message ? err.message : err);
          return json({ error: "send_failed" }, 502);
        }
        return json({ ok: true });
      }

      const detailMatch = path.match(/^\/api\/messages\/([^/]+)$/);
      const readMatch = path.match(/^\/api\/messages\/([^/]+)\/read$/);
      const starMatch = path.match(/^\/api\/messages\/([^/]+)\/star$/);
      const attMatch = path.match(/^\/api\/messages\/([^/]+)\/attachments\/(\d+)$/);

      async function getRow(id) {
        if (!validId(id)) return null;
        return env.DB.prepare(
          "SELECT id, recipient, sender, raw_b64, received_at FROM inbox WHERE id = ?"
        )
          .bind(id)
          .first();
      }

      if (method === "GET" && attMatch) {
        const row = await getRow(attMatch[1]);
        if (!row) return json({ error: "not found" }, 404);
        const index = parseInt(attMatch[2], 10);
        const parsed = parseMessage(row.raw_b64);
        const att = parsed.attachments[index];
        if (!att) return json({ error: "not found" }, 404);
        const filename = safeDownloadFilename(att.filename);
        return new Response(att.bytes, {
          status: 200,
          headers: {
            "Content-Type": "application/octet-stream",
            "Content-Disposition":
              'attachment; filename="' + filename + '"; filename*=UTF-8\'\'' +
              encodeURIComponent(filename),
            "Content-Length": String(att.bytes.length),
            ...SECURITY_HEADERS,
          },
        });
      }

      if (method === "GET" && detailMatch) {
        const row = await getRow(detailMatch[1]);
        if (!row) return json({ error: "not found" }, 404);
        await env.DB.prepare(
          "INSERT INTO message_state (id, read_at, starred) VALUES (?, ?, 0) " +
            "ON CONFLICT(id) DO UPDATE SET read_at = excluded.read_at"
        )
          .bind(row.id, nowSeconds())
          .run();
        const state = await stateMap(env);
        const parsed = parseMessage(row.raw_b64);
        const st = state.get(row.id);
        return json({
          id: row.id,
          recipient: row.recipient,
          sender: row.sender,
          subject: parsed.subject,
          text: parsed.text.slice(0, 50000),
          code: parsed.code,
          received_at: row.received_at,
          size_bytes: approxRawBytes(row.raw_b64),
          read: true,
          starred: !!(st && st.starred),
          attachments: parsed.attachments.map((a, index) => ({
            index,
            filename: a.filename,
            content_type: a.content_type,
            size: a.size,
          })),
        });
      }

      if (method === "DELETE" && detailMatch) {
        if (!validId(detailMatch[1])) return json({ error: "not found" }, 404);
        return json({ deleted: await deleteIds(env, [detailMatch[1]]) });
      }

      if (method === "POST" && readMatch) {
        const row = await getRow(readMatch[1]);
        if (!row) return json({ error: "not found" }, 404);
        const body = (await readJson(request)) || {};
        const readAt = body.read === false ? null : nowSeconds();
        await env.DB.prepare(
          "INSERT INTO message_state (id, read_at, starred) VALUES (?, ?, 0) " +
            "ON CONFLICT(id) DO UPDATE SET read_at = excluded.read_at"
        )
          .bind(row.id, readAt)
          .run();
        return json({ ok: true, read: readAt !== null });
      }

      if (method === "POST" && starMatch) {
        const row = await getRow(starMatch[1]);
        if (!row) return json({ error: "not found" }, 404);
        const body = await readJson(request);
        if (!body || typeof body.starred !== "boolean") {
          return json({ error: "expected {starred:boolean}" }, 400);
        }
        await env.DB.prepare(
          "INSERT INTO message_state (id, read_at, starred) VALUES (?, NULL, ?) " +
            "ON CONFLICT(id) DO UPDATE SET starred = excluded.starred"
        )
          .bind(row.id, body.starred ? 1 : 0)
          .run();
        return json({ ok: true, starred: body.starred });
      }

      return json({ error: "not found" }, 404);
    }

    return json({ error: "not found" }, 404);
  },
};
