// Node tests for worker.js with an in-memory mock D1.
// Run: node test.mjs
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { readFileSync, writeFileSync, unlinkSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const TEST_PASSWORD = "test-password-123";
const TEST_PULL_TOKEN = "test-pull-token";
const TEST_AI_TOKEN = "test-ai-token";
const sha256 = (s) => createHash("sha256").update(s).digest("hex");

let source = readFileSync(join(here, "worker.js"), "utf8");
source = source.replaceAll("REPLACE_WITH_SHA256_HEX", sha256(TEST_PASSWORD));
source = source.replace(/PULL_TOKEN_SHA256 = "[^"]+"/,
  `PULL_TOKEN_SHA256 = "${sha256(TEST_PULL_TOKEN)}"`);
const tmpModule = join(here, ".tmp-worker-under-test.mjs");
writeFileSync(tmpModule, source);
let importCounter = 0;
async function freshWorker() {
  importCounter += 1;
  const mod = await import(pathToFileURL(tmpModule).href + "?v=" + importCounter);
  return mod.default;
}

// ------------------------------------------------------------- mock D1
class MockDB {
  constructor() {
    this.inbox = new Map();
    this.synced = new Map();
    this.state = new Map();
  }
  prepare(sql) {
    const db = this;
    const stmt = {
      sql: sql.replace(/\s+/g, " ").trim(),
      args: [],
      bind(...args) { stmt.args = args; return stmt; },
      async run() { return db.execute(stmt.sql, stmt.args); },
      async all() { return { results: db.execute(stmt.sql, stmt.args).results || [] }; },
      async first() {
        const r = db.execute(stmt.sql, stmt.args).results || [];
        return r.length ? r[0] : null;
      },
    };
    return stmt;
  }
  async batch(statements) {
    const out = [];
    for (const stmt of statements) out.push(await stmt.run());
    return out;
  }
  execute(sql, args) {
    const ok = (changes = 0, results = []) => ({ meta: { changes }, results });
    if (sql.startsWith("CREATE TABLE")) return ok(0);
    if (sql.startsWith("INSERT INTO inbox")) {
      const [id, recipient, sender, raw_b64, received_at] = args;
      this.inbox.set(id, { id, recipient, sender, raw_b64, received_at });
      return ok(1);
    }
    if (sql.startsWith("INSERT OR IGNORE INTO synced")) {
      if (this.synced.has(args[0])) return ok(0);
      this.synced.set(args[0], args[1]);
      return ok(1);
    }
    if (sql.startsWith("INSERT INTO message_state")) {
      const cur = this.state.get(args[0]) || { id: args[0], read_at: null, starred: 0 };
      if (sql.includes("SET read_at")) cur.read_at = args[1];
      if (sql.includes("SET starred")) cur.starred = args[1];
      this.state.set(args[0], cur);
      return ok(1);
    }
    if (sql === "DELETE FROM inbox WHERE received_at < ?") {
      let n = 0;
      for (const [id, row] of this.inbox) if (row.received_at < args[0]) { this.inbox.delete(id); n++; }
      return ok(n);
    }
    if (sql === "DELETE FROM inbox WHERE id = ?") return ok(this.inbox.delete(args[0]) ? 1 : 0);
    if (sql === "DELETE FROM synced WHERE id = ?") return ok(this.synced.delete(args[0]) ? 1 : 0);
    if (sql === "DELETE FROM message_state WHERE id = ?") return ok(this.state.delete(args[0]) ? 1 : 0);
    if (sql.startsWith("DELETE FROM synced WHERE id NOT IN")) {
      let n = 0;
      for (const id of [...this.synced.keys()]) if (!this.inbox.has(id)) { this.synced.delete(id); n++; }
      return ok(n);
    }
    if (sql.startsWith("DELETE FROM message_state WHERE id NOT IN")) {
      let n = 0;
      for (const id of [...this.state.keys()]) if (!this.inbox.has(id)) { this.state.delete(id); n++; }
      return ok(n);
    }
    if (sql === "DELETE FROM inbox") { const n = this.inbox.size; this.inbox.clear(); return ok(n); }
    if (sql === "DELETE FROM synced") { const n = this.synced.size; this.synced.clear(); return ok(n); }
    if (sql === "DELETE FROM message_state") { const n = this.state.size; this.state.clear(); return ok(n); }
    if (sql.includes("MAX(received_at)")) {
      let bytes = 0; let newest = null; let oldest = null;
      for (const row of this.inbox.values()) {
        bytes += row.raw_b64.length;
        newest = newest === null ? row.received_at : Math.max(newest, row.received_at);
        oldest = oldest === null ? row.received_at : Math.min(oldest, row.received_at);
      }
      return ok(0, [{ c: this.inbox.size, bytes, newest_at: newest, oldest_at: oldest }]);
    }
    if (sql.startsWith("SELECT COUNT(*) AS c, COALESCE(SUM(LENGTH(raw_b64))")) {
      let bytes = 0;
      for (const row of this.inbox.values()) bytes += row.raw_b64.length;
      return ok(0, [{ c: this.inbox.size, bytes }]);
    }
    if (sql.startsWith("SELECT COUNT(*) AS c FROM inbox")) return ok(0, [{ c: this.inbox.size }]);
    if (sql.startsWith("SELECT id FROM inbox ORDER BY received_at ASC")) {
      const rows = [...this.inbox.values()]
        .sort((a, b) => a.received_at - b.received_at || a.id.localeCompare(b.id))
        .slice(0, args[0]).map((r) => ({ id: r.id }));
      return ok(0, rows);
    }
    if (sql.includes("WHERE id NOT IN (SELECT id FROM synced)")) {
      const rows = [...this.inbox.values()].filter((r) => !this.synced.has(r.id))
        .sort((a, b) => a.received_at - b.received_at || a.id.localeCompare(b.id))
        .slice(0, args[0]);
      return ok(0, rows);
    }
    if (sql.includes("lower(recipient) = lower(?)")) {
      // findLatestCode: (to, since) limit 20. AI list: (to, to, since, limit).
      const isList = args.length === 4;
      const to = isList ? args[1] : args[0];
      const since = isList ? args[2] : args[1];
      const limit = isList ? args[3] : 20;
      const rows = [...this.inbox.values()]
        .filter((r) => (!to || r.recipient.toLowerCase() === String(to).toLowerCase()) && r.received_at >= since)
        .sort((a, b) => b.received_at - a.received_at || b.id.localeCompare(a.id))
        .slice(0, limit);
      return ok(0, rows);
    }
    if (sql.includes("WHERE id = ?")) {
      const row = this.inbox.get(args[0]);
      return ok(0, row ? [row] : []);
    }
    if (sql.startsWith("SELECT id, read_at, starred FROM message_state")) {
      return ok(0, [...this.state.values()]);
    }
    if (sql.includes("ORDER BY received_at DESC")) {
      const rows = [...this.inbox.values()]
        .sort((a, b) => b.received_at - a.received_at || b.id.localeCompare(a.id))
        .slice(0, args[0]);
      return ok(0, rows);
    }
    throw new Error("mock D1: unhandled SQL: " + sql);
  }
}

// ------------------------------------------------------------- helpers
let passed = 0;
async function test(name, fn) {
  await fn();
  passed += 1;
  console.log("ok -", name);
}
function makeEnv(extra = {}) {
  return { DB: new MockDB(), ...extra };
}
async function call(worker, env, path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  let body = opts.body;
  if (body !== undefined && typeof body !== "string") {
    body = JSON.stringify(body);
    headers["Content-Type"] = "application/json";
  }
  return worker.fetch(new Request("http://inbox.test" + path, { method: opts.method || "GET", headers, body }), env);
}
async function login(worker, env) {
  const res = await call(worker, env, "/login", {
    method: "POST", headers: { "X-Requested-With": "fetch" }, body: { password: TEST_PASSWORD },
  });
  assert.equal(res.status, 200);
  const setCookie = res.headers.get("set-cookie") || "";
  return setCookie.split(";")[0];
}
const auth = (cookie) => ({ Cookie: cookie, "X-Requested-With": "fetch" });
const bearer = { Authorization: "Bearer " + TEST_PULL_TOKEN };
const aiBearer = { Authorization: "Bearer " + TEST_AI_TOKEN };

async function deliver(worker, env, { to = "code1@example.com", from = "noreply@service.example", raw }) {
  let rejected = null;
  const bytes = typeof raw === "string" ? new TextEncoder().encode(raw) : raw;
  await worker.email(
    { to, from, raw: bytes, setReject(reason) { rejected = reason; } },
    env, {}
  );
  return rejected;
}
const plainMail = (subject, body) =>
  `From: noreply@service.example\r\nTo: code1@example.com\r\nSubject: ${subject}\r\n` +
  `Content-Type: text/plain; charset=utf-8\r\n\r\n${body}\r\n`;

// ------------------------------------------------------------- tests
try {
  await test("health public, everything else locked, security headers", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    await deliver(worker, env, { raw: plainMail("Your code", "Your verification code is 482916") });
    const health = await call(worker, env, "/health");
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { ok: true });
    for (const path of ["/api/messages", "/api/config", "/pull"]) {
      const res = await call(worker, env, path);
      assert.equal(res.status, 401, path);
      const text = await res.text();
      assert.ok(!text.includes("482916"), path + " must not leak code");
    }
    const page = await call(worker, env, "/inbox");
    const htmlText = await page.text();
    assert.ok(htmlText.includes("Sign in"));
    assert.ok(!htmlText.includes("482916"));
    assert.match(page.headers.get("content-security-policy"), /default-src 'none'/);
    assert.match(page.headers.get("content-security-policy"), /frame-ancestors 'none'/);
    assert.equal(page.headers.get("x-frame-options"), "DENY");
    assert.equal(page.headers.get("x-content-type-options"), "nosniff");
    assert.equal(page.headers.get("cache-control"), "no-store");
  });

  await test("email store + oversize reject, no forward", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    assert.equal(await deliver(worker, env, { raw: plainMail("Hi", "hello") }), null);
    assert.equal(env.DB.inbox.size, 1);
    const big = new Uint8Array(1400001).fill(97);
    const rejected = await deliver(worker, env, { raw: big });
    assert.match(rejected, /Temporary failure/);
    assert.equal(env.DB.inbox.size, 1);
  });

  await test("login wrong/right, cookie flags, tampered + expired cookie, logout CSRF", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    const wrong = await call(worker, env, "/login", {
      method: "POST", headers: { "X-Requested-With": "fetch" }, body: { password: "nope" },
    });
    assert.equal(wrong.status, 401);
    assert.deepEqual(await wrong.json(), { error: "invalid password" });
    const res = await call(worker, env, "/login", {
      method: "POST", headers: { "X-Requested-With": "fetch" }, body: { password: TEST_PASSWORD },
    });
    assert.equal(res.status, 200);
    const setCookie = res.headers.get("set-cookie");
    assert.match(setCookie, /HttpOnly/);
    assert.match(setCookie, /Secure/);
    assert.match(setCookie, /SameSite=Strict/);
    const cookie = setCookie.split(";")[0];
    assert.equal((await call(worker, env, "/api/messages", { headers: auth(cookie) })).status, 200);
    const tampered = cookie.slice(0, -2) + "zz";
    assert.equal((await call(worker, env, "/api/messages", { headers: auth(tampered) })).status, 401);
    // Expired but correctly signed cookie must be rejected.
    const expiry = Math.floor(Date.now() / 1000) - 60;
    const sig = createHmac("sha256", "mail-inbox-session:" + sha256(TEST_PASSWORD))
      .update("session:" + expiry).digest("hex");
    const expired = `mail_session=${expiry}.${sig}`;
    assert.equal((await call(worker, env, "/api/messages", { headers: auth(expired) })).status, 401);
    // Logout needs CSRF header.
    assert.equal((await call(worker, env, "/logout", { method: "POST", headers: { Cookie: cookie } })).status, 403);
    const out = await call(worker, env, "/logout", { method: "POST", headers: auth(cookie) });
    assert.equal(out.status, 200);
    assert.match(out.headers.get("set-cookie"), /Max-Age=0/);
  });

  await test("login rate limit after 10 failures", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    for (let i = 0; i < 10; i++) {
      const res = await call(worker, env, "/login", {
        method: "POST",
        headers: { "X-Requested-With": "fetch", "cf-connecting-ip": "198.51.100.7" },
        body: { password: "wrong-" + i },
      });
      assert.equal(res.status, 401);
    }
    const blocked = await call(worker, env, "/login", {
      method: "POST",
      headers: { "X-Requested-With": "fetch", "cf-connecting-ip": "198.51.100.7" },
      body: { password: TEST_PASSWORD },
    });
    assert.equal(blocked.status, 429);
  });

  await test("MIME parsing + code extraction variants, search/filter/read/star", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    const cookie = await login(worker, env);
    // plain
    await deliver(worker, env, { to: "a@example.com", raw: plainMail("Login code", "Your verification code is 482916. It expires soon.") });
    // multipart with base64 text part
    const b64body = Buffer.from("Your one-time code: 731205\nThanks").toString("base64");
    const multipart =
      "From: x@svc.example\r\nTo: b@example.com\r\nSubject: Verify\r\n" +
      'Content-Type: multipart/alternative; boundary="BB"\r\n\r\n' +
      "--BB\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
      b64body + "\r\n--BB\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>code 000000</p>\r\n--BB--\r\n";
    await deliver(worker, env, { to: "b@example.com", from: "x@svc.example", raw: multipart });
    // quoted-printable + encoded-word Persian subject (کد تایید)
    const subjectWord = "=?UTF-8?B?" + Buffer.from("کد تایید شما").toString("base64") + "?=";
    const qp =
      "From: y@svc.example\r\nTo: a@example.com\r\nSubject: " + subjectWord + "\r\n" +
      "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
      "Your code is 905=31=32 done\r\n";
    await deliver(worker, env, { to: "a@example.com", from: "y@svc.example", raw: qp });
    // no code: year + tracking number must not be extracted
    await deliver(worker, env, { to: "a@example.com", raw: plainMail("Receipt 2026", "Order 12345678 shipped in 2026. Total $49.99") });

    const list = await (await call(worker, env, "/api/messages?limit=100", { headers: auth(cookie) })).json();
    assert.equal(list.total_count, 4);
    const codes = list.messages.map((m) => m.code).sort();
    assert.deepEqual(codes, ["482916", "731205", "90512", null].sort((a, b) => String(a).localeCompare(String(b))));
    const persian = list.messages.find((m) => m.code === "90512");
    assert.equal(persian.subject, "کد تایید شما");

    // search + recipient filter
    const searched = await (await call(worker, env, "/api/messages?q=731205", { headers: auth(cookie) })).json();
    assert.equal(searched.messages.length, 1);
    assert.equal(searched.messages[0].recipient, "b@example.com");
    const filtered = await (await call(worker, env, "/api/messages?to=A@example.com", { headers: auth(cookie) })).json();
    assert.equal(filtered.messages.length, 3);

    // unread -> open marks read -> unread filter; star filter
    const target = list.messages.find((m) => m.code === "482916");
    assert.equal(target.read, false);
    const detail = await (await call(worker, env, "/api/messages/" + target.id, { headers: auth(cookie) })).json();
    assert.match(detail.text, /482916/);
    assert.equal(detail.read, true);
    const unread = await (await call(worker, env, "/api/messages?unread=1", { headers: auth(cookie) })).json();
    assert.ok(!unread.messages.some((m) => m.id === target.id));
    // mutation without CSRF header rejected
    const noCsrf = await call(worker, env, "/api/messages/" + target.id + "/star", {
      method: "POST", headers: { Cookie: cookie }, body: { starred: true },
    });
    assert.equal(noCsrf.status, 403);
    const starred = await call(worker, env, "/api/messages/" + target.id + "/star", {
      method: "POST", headers: auth(cookie), body: { starred: true },
    });
    assert.equal(starred.status, 200);
    const starredList = await (await call(worker, env, "/api/messages?starred=1", { headers: auth(cookie) })).json();
    assert.deepEqual(starredList.messages.map((m) => m.id), [target.id]);
    // mark unread again
    await call(worker, env, "/api/messages/" + target.id + "/read", {
      method: "POST", headers: auth(cookie), body: { read: false },
    });
    const unread2 = await (await call(worker, env, "/api/messages?unread=1", { headers: auth(cookie) })).json();
    assert.ok(unread2.messages.some((m) => m.id === target.id));
  });

  await test("HTML-only mail strips button link (confirmation button not clickable)", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    const cookie = await login(worker, env);
    const raw =
      "From: notification@service.example\r\nTo: one@example.com\r\nSubject: Action needed\r\n" +
      "Content-Type: text/html; charset=utf-8\r\n\r\n" +
      '<html><body><p>Confirm you are human</p>' +
      '<a href="https://www.meta.com/confirm/?token=abc123&amp;next=home"><span>Continue</span></a>' +
      '<a href="javascript:alert(1)">bad</a></body></html>\r\n';
    await deliver(worker, env, { to: "one@example.com", from: "notification@service.example", raw });
    const list = await (await call(worker, env, "/api/messages", { headers: auth(cookie) })).json();
    const detail = await (await call(worker, env, "/api/messages/" + list.messages[0].id, { headers: auth(cookie) })).json();
    assert.ok(detail.text.includes("Continue"), detail.text);
    assert.ok(!detail.text.includes("https://"), detail.text);
    assert.ok(!detail.text.includes("token=abc123"), detail.text);
    assert.ok(!detail.text.includes("javascript:"), detail.text);
  });

  await test("attachment parse + safe download", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    const cookie = await login(worker, env);
    const fileBytes = Buffer.from("<html><script>alert(1)</script></html>");
    const raw =
      "From: x@svc.example\r\nTo: a@example.com\r\nSubject: File\r\n" +
      'Content-Type: multipart/mixed; boundary="MM"\r\n\r\n' +
      "--MM\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nSee attached. Your code is 112233\r\n" +
      '--MM\r\nContent-Type: text/html; name="../../evil".html"\r\n' +
      'Content-Disposition: attachment; filename="../../evil".html"\r\n' +
      "Content-Transfer-Encoding: base64\r\n\r\n" + fileBytes.toString("base64") + "\r\n--MM--\r\n";
    await deliver(worker, env, { raw });
    const list = await (await call(worker, env, "/api/messages", { headers: auth(cookie) })).json();
    assert.equal(list.messages[0].attachment_count, 1);
    const id = list.messages[0].id;
    const detail = await (await call(worker, env, "/api/messages/" + id, { headers: auth(cookie) })).json();
    assert.equal(detail.attachments[0].size, fileBytes.length);
    // unauthenticated download blocked
    assert.equal((await call(worker, env, `/api/messages/${id}/attachments/0`)).status, 401);
    const dl = await call(worker, env, `/api/messages/${id}/attachments/0`, { headers: auth(cookie) });
    assert.equal(dl.status, 200);
    assert.equal(dl.headers.get("content-type"), "application/octet-stream");
    assert.equal(dl.headers.get("x-content-type-options"), "nosniff");
    const disposition = dl.headers.get("content-disposition");
    assert.match(disposition, /^attachment; filename="[A-Za-z0-9._-]+"/);
    assert.ok(!disposition.includes(".."));
    assert.deepEqual(Buffer.from(await dl.arrayBuffer()), fileBytes);
  });

  await test("pull/ack semantics: acked not re-pulled, inbox copy remains", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    const cookie = await login(worker, env);
    await deliver(worker, env, { raw: plainMail("Code", "verification code 654321") });
    const pulled = await (await call(worker, env, "/pull?limit=10", { headers: bearer })).json();
    assert.equal(pulled.length, 1);
    const ack = await (await call(worker, env, "/ack", {
      method: "POST", headers: bearer, body: { ids: [pulled[0].id] },
    })).json();
    assert.deepEqual(ack, { acked: 1, deleted: 1 });
    const pulled2 = await (await call(worker, env, "/pull?limit=10", { headers: bearer })).json();
    assert.equal(pulled2.length, 0);
    const list = await (await call(worker, env, "/api/messages", { headers: auth(cookie) })).json();
    assert.equal(list.total_count, 1);
    assert.equal(list.messages[0].code, "654321");
  });

  await test("retention: 7-day expiry + newest-2000 cap", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    const cookie = await login(worker, env);
    const now = Math.floor(Date.now() / 1000);
    const rawB64 = Buffer.from(plainMail("Code", "verification code 111222")).toString("base64");
    for (let i = 0; i < 2005; i++) {
      const id = "id-" + String(i).padStart(4, "0");
      env.DB.inbox.set(id, { id, recipient: "a@example.com", sender: "x@svc.example", raw_b64: rawB64, received_at: now - 1000 + i });
    }
    env.DB.inbox.set("old-one", { id: "old-one", recipient: "a@example.com", sender: "x@svc.example", raw_b64: rawB64, received_at: now - 8 * 86400 });
    const list = await (await call(worker, env, "/api/messages?limit=5", { headers: auth(cookie) })).json();
    assert.equal(list.total_count, 2000);
    assert.ok(!env.DB.inbox.has("old-one"));
    assert.ok(env.DB.inbox.has("id-2004"));
    assert.ok(!env.DB.inbox.has("id-0000"));
  });

  await test("copy & delete path + delete all", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    const cookie = await login(worker, env);
    await deliver(worker, env, { raw: plainMail("Code", "verification code 998877") });
    await deliver(worker, env, { raw: plainMail("Other", "hello") });
    let list = await (await call(worker, env, "/api/messages", { headers: auth(cookie) })).json();
    const withCode = list.messages.find((m) => m.code === "998877");
    // UI copies first, then calls DELETE (this is that API path).
    const del = await call(worker, env, "/api/messages/" + withCode.id, { method: "DELETE", headers: auth(cookie) });
    assert.equal(del.status, 200);
    list = await (await call(worker, env, "/api/messages", { headers: auth(cookie) })).json();
    assert.equal(list.total_count, 1);
    const cleanup = await (await call(worker, env, "/api/cleanup", {
      method: "POST", headers: auth(cookie), body: { all: true },
    })).json();
    assert.equal(cleanup.deleted, 1);
    list = await (await call(worker, env, "/api/messages", { headers: auth(cookie) })).json();
    assert.equal(list.total_count, 0);
  });

  await test("XSS: email content never rendered as HTML", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    const cookie = await login(worker, env);
    const payload = "<script>alert(1)</script>";
    await deliver(worker, env, { raw: plainMail(payload, "code 135790 " + payload) });
    const page = await (await call(worker, env, "/inbox", { headers: auth(cookie) })).text();
    assert.ok(!page.includes(payload));
    assert.ok(page.includes("textContent"));
    assert.ok(!page.includes("innerHTML"));
    const list = await (await call(worker, env, "/api/messages", { headers: auth(cookie) })).json();
    assert.equal(list.messages[0].subject, payload); // JSON string, rendered via textContent in UI
  });

  await test("send: header injection rejected, 501 without binding, mock binding success", async () => {
    const worker = await freshWorker();
    const envNoBinding = makeEnv();
    const cookie = await login(worker, envNoBinding);
    const injection = await call(worker, envNoBinding, "/api/send", {
      method: "POST", headers: auth(cookie),
      body: { from: "mailbox@example.com", to: "a@b.example", subject: "Hi\r\nBcc: victim@x.example", text: "hello" },
    });
    assert.equal(injection.status, 400);
    const badFrom = await call(worker, envNoBinding, "/api/send", {
      method: "POST", headers: auth(cookie),
      body: { from: "sender@other.example", to: "a@b.example", subject: "Hi", text: "hello" },
    });
    assert.equal(badFrom.status, 400);
    const notEnabled = await call(worker, envNoBinding, "/api/send", {
      method: "POST", headers: auth(cookie),
      body: { from: "mailbox@example.com", to: "a@b.example", subject: "Hi", text: "hello" },
    });
    assert.equal(notEnabled.status, 501);
    assert.deepEqual(await notEnabled.json(), { error: "sending_not_enabled" });
    const cfg = await (await call(worker, envNoBinding, "/api/config", { headers: auth(cookie) })).json();
    assert.equal(cfg.sending_enabled, false);

    const sent = [];
    const envBinding = makeEnv({ SEND_EMAIL: { async send(arg) { sent.push(arg); } } });
    const cookie2 = await login(worker, envBinding);
    const ok = await call(worker, envBinding, "/api/send", {
      method: "POST", headers: auth(cookie2),
      body: { from: "test@example.com", to: "a@b.example", subject: "سلام", text: "Hello body" },
    });
    assert.equal(ok.status, 200);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].from, "test@example.com");
    assert.equal(sent[0].to, "a@b.example");
    assert.equal(sent[0].subject, "سلام");
    assert.equal(sent[0].text, "Hello body");
    // send without CSRF header rejected even with binding
    const noCsrf = await call(worker, envBinding, "/api/send", {
      method: "POST", headers: { Cookie: cookie2 },
      body: { from: "mailbox@example.com", to: "a@b.example", subject: "Hi", text: "x" },
    });
    assert.equal(noCsrf.status, 403);
    assert.equal(sent.length, 1);
  });

  await test("robot API removed: v1/code/inject 404 even with old AI/pull tokens, UI still works", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    await deliver(worker, env, { raw: plainMail("Verify", "Your verification code is 482916") });
    const id = [...env.DB.inbox.keys()][0];
    for (const [path, opts] of [
      ["/api/v1/health", {}],
      ["/api/v1/code?to=code1@example.com&wait=1&delete=1", {}],
      ["/api/v1/messages", {}],
      ["/api/v1/messages/" + id, {}],
      ["/api/v1/messages/" + id, { method: "DELETE" }],
      ["/api/v1/stats", {}],
      ["/api/v1/test/inject", { method: "POST", body: { messages: [] } }],
      ["/api/code?to=code1@example.com&delete=1", {}],
    ]) {
      for (const headers of [{}, aiBearer, bearer]) {
        const res = await call(worker, env, path, { ...opts, headers });
        assert.equal(res.status, 404, path);
        assert.ok(!(await res.text()).includes("482916"), path + " must not leak code");
      }
    }
    assert.equal(env.DB.inbox.size, 1);
    // UI login + list unaffected
    const cookie = await login(worker, env);
    const list = await (await call(worker, env, "/api/messages", { headers: auth(cookie) })).json();
    assert.equal(list.total_count, 1);
    assert.equal(list.messages[0].code, "482916");
  });

  await test("security regressions: login CSRF, XFF spoof, body/ack caps", async () => {
    const worker = await freshWorker(); const env = makeEnv();
    // Login without CSRF header is rejected even with the right password.
    const noCsrf = await call(worker, env, "/login", {
      method: "POST", body: { password: TEST_PASSWORD },
    });
    assert.equal(noCsrf.status, 403);
    // Rotating spoofed x-forwarded-for must not bypass the login rate limit
    // (no cf-connecting-ip in tests, so all share the "unknown" bucket).
    let lastStatus = 0;
    for (let i = 0; i < 12; i++) {
      const res = await call(worker, env, "/login", {
        method: "POST",
        headers: { "X-Requested-With": "fetch", "x-forwarded-for": `10.0.0.${i}` },
        body: { password: "wrong-" + i },
      });
      lastStatus = res.status;
    }
    assert.equal(lastStatus, 429);
    // Oversized JSON body is rejected, not parsed.
    const worker2 = await freshWorker(); const env2 = makeEnv();
    const big = await call(worker2, env2, "/login", {
      method: "POST", headers: { "X-Requested-With": "fetch" },
      body: { password: "x".repeat(10000) },
    });
    assert.equal(big.status, 401);
    // Ack with an unbounded ids array is rejected.
    const ack = await call(worker2, env2, "/ack", {
      method: "POST", headers: bearer,
      body: { ids: Array.from({ length: 1001 }, (_, i) => "id-" + i) },
    });
    assert.equal(ack.status, 400);
  });

  console.log(`\nAll ${passed} tests passed.`);
} finally {
  try { unlinkSync(tmpModule); } catch {}
}
