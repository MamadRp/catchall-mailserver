// code-finder: robot-first code lookup on Cloudflare. NOT a mailbox.
// Reads the same D1 database (binding DB -> "mail-inbox", table inbox)
// that the mail-to-server Worker fills. Enter an email address, get the
// latest verification code for exactly that recipient. No inbox list,
// no message browsing, no sending, no email receiving here.
//
// API only. No page, no login, no session, no password surface.
// Auth: Bearer token, or ?key= query param for browser-only robots that
// can only open a link (no Authorization header). Only SHA-256 hash
// embedded (placeholder in source, substituted in worker.deploy.js).
// Scoped to /api/code and /api/health. Token is never logged.
const AI_API_TOKEN_SHA256 = "REPLACE_WITH_AI_TOKEN_SHA256_HEX";
const AI_RATE_LIMIT = 60;
const AI_RATE_WINDOW_SECONDS = 60;
const AI_WAIT_MAX_SECONDS = 25;
const AI_WAIT_POLL_MS = 1500;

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

function nowSeconds() {
  return Math.floor(Date.now() / 1000);
}

// --------------------------------------------------------------------- auth

function bearerToken(request) {
  const header = request.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ")) return "";
  return header.slice(7).trim();
}

async function aiAuthorized(request, url) {
  const token = bearerToken(request) || (url ? url.searchParams.get("key") || "" : "");
  if (!token || token.length > 512) return false;
  return timingSafeEqual(await sha256Hex(token), AI_API_TOKEN_SHA256);
}

// Per-isolate AI API rate limit (not shared across isolates/locations).
// Counts every API request per IP.
function pruneAttempts(map, now) {
  if (map.size <= 10000) return;
  for (const [key, rec] of map) if (rec.reset <= now) map.delete(key);
  while (map.size > 10000) map.delete(map.keys().next().value);
}
const aiAttempts = new Map();
function aiRateLimited(ip) {
  const now = nowSeconds();
  pruneAttempts(aiAttempts, now);
  const rec = aiAttempts.get(ip);
  if (!rec || rec.reset <= now) {
    aiAttempts.set(ip, { count: 1, reset: now + AI_RATE_WINDOW_SECONDS });
    return false;
  }
  rec.count += 1;
  return rec.count > AI_RATE_LIMIT;
}

function clientIp(request) {
  // Only cf-connecting-ip is set by Cloudflare itself. x-forwarded-for is
  // client-spoofable, so trusting it would let an attacker rotate fake IPs
  // and bypass the API rate limit.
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
    console.error("code-finder parse failed:", err && err.message ? err.message : err);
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

// ------------------------------------------------------------------ helpers

function hasCRLF(value) {
  return /[\r\n]/.test(String(value || ""));
}

function parseSince(url) {
  let since = parseInt(url.searchParams.get("since") || "0", 10);
  if (!Number.isFinite(since) || since < 0) since = 0;
  return since;
}

function parseWait(url) {
  let wait = parseInt(url.searchParams.get("wait") || "0", 10);
  if (!Number.isFinite(wait) || wait < 0) wait = 0;
  return Math.min(wait, AI_WAIT_MAX_SECONDS);
}

async function findLatestCode(env, to, since) {
  const { results } = await env.DB.prepare(
    "SELECT id, recipient, sender, raw_b64, received_at FROM inbox " +
      "WHERE lower(recipient) = lower(?) AND received_at >= ? " +
      "ORDER BY received_at DESC, id DESC LIMIT 20"
  )
    .bind(to, since)
    .all();
  for (const row of results || []) {
    const parsed = parseMessage(row.raw_b64, { skipAttachmentBytes: true });
    if (!parsed.code) continue;
    return {
      code: parsed.code,
      to: row.recipient,
      from: row.sender,
      received_at: row.received_at,
      _id: row.id,
    };
  }
  return null;
}

async function codeResponse(env, url) {
  const to = (url.searchParams.get("to") || "").trim();
  if (!to || to.length > 200 || hasCRLF(to) || !to.includes("@")) {
    return json({ error: "missing_to" }, 400);
  }
  const since = parseSince(url);
  const deadline = Date.now() + parseWait(url) * 1000;
  for (;;) {
    const found = await findLatestCode(env, to, since);
    if (found) {
      const { _id, ...body } = found;
      if (url.searchParams.get("delete") === "1") {
        await env.DB.prepare("DELETE FROM inbox WHERE id = ?").bind(_id).run();
      }
      return json(body);
    }
    const remaining = deadline - Date.now();
    if (remaining <= 0) return json({ error: "no code found" }, 404);
    await new Promise((resolve) =>
      setTimeout(resolve, Math.min(AI_WAIT_POLL_MS, remaining))
    );
  }
}

// ------------------------------------------------------------------- routes

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    try {
      // ---- robot API (Bearer token or ?key= for browser-only robots) ----
      if (path === "/api/code" || path === "/api/health") {
        if (method !== "GET") return json({ error: "not found" }, 404);
        if (aiRateLimited(clientIp(request))) {
          return json({ error: "too_many_requests" }, 429);
        }
        if (!(await aiAuthorized(request, url))) {
          return json({ error: "unauthorized" }, 401);
        }
        if (path === "/api/health") {
          return json({ ok: true, service: "code-finder", version: 1 });
        }
        return await codeResponse(env, url);
      }

      return json({ error: "not found" }, 404);
    } catch (err) {
      console.error("code-finder error:", err && err.message ? err.message : err);
      return json({ error: "internal_error" }, 500);
    }
  },
};
