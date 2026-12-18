// Node tests for code-finder worker.js with an in-memory mock D1.
// Run: node test.mjs
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync, unlinkSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const TEST_AI_TOKEN = "test-ai-token-456";
const sha256 = (s) => createHash("sha256").update(s).digest("hex");

let source = readFileSync(join(here, "worker.js"), "utf8");
source = source.replaceAll("REPLACE_WITH_AI_TOKEN_SHA256_HEX", sha256(TEST_AI_TOKEN));
const tmpModule = join(here, ".tmp-worker-under-test.mjs");
writeFileSync(tmpModule, source);
let importCounter = 0;
async function freshWorker() {
  importCounter += 1;
  const mod = await import(pathToFileURL(tmpModule).href + "?v=" + importCounter);
  return mod.default;
}

class MockDB {
  constructor() {
    this.inbox = new Map();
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
  execute(sql, args) {
    const ok = (changes = 0, results = []) => ({ meta: { changes }, results });
    if (sql.startsWith("SELECT id, recipient, sender, raw_b64, received_at FROM inbox")) {
      const [to, since] = args;
      const rows = [...this.inbox.values()]
        .filter((r) => r.recipient.toLowerCase() === String(to).toLowerCase() && r.received_at >= since)
        .sort((a, b) => b.received_at - a.received_at || (a.id < b.id ? 1 : -1))
        .slice(0, 20);
      return ok(0, rows);
    }
    if (sql === "DELETE FROM inbox WHERE id = ?") {
      return ok(this.inbox.delete(args[0]) ? 1 : 0);
    }
    throw new Error("mock D1: unhandled SQL: " + sql);
  }
}

let seq = 0;
function addMail(db, { to, from = "noreply@service.example", subject = "Verify", body, at }) {
  seq += 1;
  const raw =
    `From: ${from}\r\nTo: ${to}\r\nSubject: ${subject}\r\n` +
    `Content-Type: text/plain; charset="utf-8"\r\n\r\n${body}\r\n`;
  const id = "id-" + String(seq).padStart(4, "0");
  db.inbox.set(id, {
    id,
    recipient: to,
    sender: from,
    raw_b64: Buffer.from(raw, "utf8").toString("base64"),
    received_at: at,
  });
  return id;
}

const BASE = "https://code-finder.example";
function req(path, opts = {}) {
  return new Request(BASE + path, opts);
}
const bearer = (token) => ({ Authorization: "Bearer " + token });

let passed = 0;
async function test(name, fn) {
  await fn();
  passed += 1;
  console.log("ok - " + name);
}

try {
  await test("API only: root and page routes 404, no login surface", async () => {
    const w = await freshWorker();
    const env = { DB: new MockDB() };
    for (const path of ["/", "/login", "/logout", "/api/session/code?to=me@example.com"]) {
      const res = await w.fetch(req(path, { headers: bearer(TEST_AI_TOKEN) }), env);
      assert.equal(res.status, 404, path);
      assert.doesNotMatch(await res.text(), /Password|Sign in|Find code/);
    }
    const post = await w.fetch(req("/login", { method: "POST" }), env);
    assert.equal(post.status, 404);
  });

  await test("robot API rejects missing/wrong token, accepts right token on health", async () => {
    const w = await freshWorker();
    const env = { DB: new MockDB() };
    assert.equal((await w.fetch(req("/api/health"), env)).status, 401);
    assert.equal((await w.fetch(req("/api/health", { headers: bearer("wrong") }), env)).status, 401);
    assert.equal((await w.fetch(req("/api/code?to=a@example.com"), env)).status, 401);
    const ok = await w.fetch(req("/api/health", { headers: bearer(TEST_AI_TOKEN) }), env);
    assert.equal(ok.status, 200);
    assert.deepEqual(await ok.json(), { ok: true, service: "code-finder", version: 1 });
  });

  await test("key query param auth for browser-only robots", async () => {
    const w = await freshWorker();
    const db = new MockDB();
    const now = Math.floor(Date.now() / 1000);
    addMail(db, { to: "link@example.com", body: "Your verification code is 777777", at: now });
    const env = { DB: db };
    // Right key in URL, no header: health + code work by opening a link.
    const health = await w.fetch(req("/api/health?key=" + TEST_AI_TOKEN), env);
    assert.equal(health.status, 200);
    const code = await w.fetch(req("/api/code?to=link@example.com&wait=25&delete=1&key=" + TEST_AI_TOKEN), env);
    assert.equal(code.status, 200);
    assert.equal((await code.json()).code, "777777");
    // Wrong key / empty key / no key and no header: generic 401.
    assert.equal((await w.fetch(req("/api/health?key=wrong"), env)).status, 401);
    assert.equal((await w.fetch(req("/api/code?to=link@example.com&key=wrong"), env)).status, 401);
    assert.equal((await w.fetch(req("/api/health?key="), env)).status, 401);
    assert.equal((await w.fetch(req("/api/health"), env)).status, 401);
    // Bearer still works alongside.
    assert.equal((await w.fetch(req("/api/health", { headers: bearer(TEST_AI_TOKEN) }), env)).status, 200);
  });

  await test("exact recipient among many, case-insensitive, latest code wins", async () => {
    const w = await freshWorker();
    const db = new MockDB();
    const now = Math.floor(Date.now() / 1000);
    addMail(db, { to: "other@example.com", body: "Your verification code is 111111", at: now });
    addMail(db, { to: "target@example.com", body: "Your verification code is 222222", at: now - 60 });
    addMail(db, { to: "target@example.com", from: "auth@service.example", body: "Your verification code is 333333", at: now });
    addMail(db, { to: "target2@example.com", body: "Your verification code is 444444", at: now + 10 });
    const res = await w.fetch(
      req("/api/code?to=TARGET@example.com", { headers: bearer(TEST_AI_TOKEN) }),
      { DB: db }
    );
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.code, "333333");
    assert.equal(body.to, "target@example.com");
    assert.equal(body.from, "auth@service.example");
    assert.equal(body.received_at, now);
    assert.deepEqual(Object.keys(body).sort(), ["code", "from", "received_at", "to"]);
  });

  await test("404 when no code, 400 when to missing/invalid", async () => {
    const w = await freshWorker();
    const env = { DB: new MockDB() };
    const nf = await w.fetch(req("/api/code?to=nobody@example.com", { headers: bearer(TEST_AI_TOKEN) }), env);
    assert.equal(nf.status, 404);
    assert.deepEqual(await nf.json(), { error: "no code found" });
    assert.equal((await w.fetch(req("/api/code", { headers: bearer(TEST_AI_TOKEN) }), env)).status, 400);
    assert.equal((await w.fetch(req("/api/code?to=notanemail", { headers: bearer(TEST_AI_TOKEN) }), env)).status, 400);
  });

  await test("wait polls until code arrives", async () => {
    const w = await freshWorker();
    const db = new MockDB();
    const now = Math.floor(Date.now() / 1000);
    setTimeout(() => {
      addMail(db, { to: "late@example.com", body: "Your verification code is 555555", at: now });
    }, 300);
    const started = Date.now();
    const res = await w.fetch(
      req("/api/code?to=late@example.com&wait=10", { headers: bearer(TEST_AI_TOKEN) }),
      { DB: db }
    );
    assert.equal(res.status, 200);
    assert.equal((await res.json()).code, "555555");
    assert.ok(Date.now() - started >= 300, "should have waited for arrival");
  });

  await test("delete=1 removes the message row after return", async () => {
    const w = await freshWorker();
    const db = new MockDB();
    const now = Math.floor(Date.now() / 1000);
    const id = addMail(db, { to: "gone@example.com", body: "Your verification code is 666666", at: now });
    const res = await w.fetch(
      req("/api/code?to=gone@example.com&delete=1", { headers: bearer(TEST_AI_TOKEN) }),
      { DB: db }
    );
    assert.equal(res.status, 200);
    assert.equal((await res.json()).code, "666666");
    assert.equal(db.inbox.has(id), false);
    const again = await w.fetch(
      req("/api/code?to=gone@example.com", { headers: bearer(TEST_AI_TOKEN) }),
      { DB: db }
    );
    assert.equal(again.status, 404);
  });

  await test("unknown routes 404, no mailbox surface", async () => {
    const w = await freshWorker();
    const env = { DB: new MockDB() };
    for (const path of ["/inbox", "/api/messages", "/api/v1/code", "/pull", "/api/stats", "/api/session/code"]) {
      const res = await w.fetch(req(path, { headers: bearer(TEST_AI_TOKEN) }), env);
      assert.equal(res.status, 404, path);
    }
  });

  await test("robot API rate limit kicks in", async () => {
    const w = await freshWorker();
    const env = { DB: new MockDB() };
    let last = null;
    for (let i = 0; i < 65; i++) {
      last = await w.fetch(req("/api/health", {
        headers: { ...bearer(TEST_AI_TOKEN), "cf-connecting-ip": "203.0.113.9" },
      }), env);
    }
    assert.equal(last.status, 429);
  });

  console.log(`\n${passed} tests passed`);
} finally {
  try { unlinkSync(tmpModule); } catch { /* already gone */ }
}
