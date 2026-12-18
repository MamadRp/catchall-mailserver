#!/usr/bin/env python3
"""Local mail API + Code Finder for the example.com mailbox (VM localhost only).

API binds 127.0.0.1:8090; all endpoints except /health require
Authorization: Bearer <token> where token is in /root/mailapi-token.txt.
Code Finder binds 127.0.0.1:8091 with no token in the browser: it is only
reachable through an SSH tunnel to 127.0.0.1:8081 (local-only,
same trust boundary as the Roundcube panel route). Reads Maildir directly;
header index cached in memory, refreshed when the Maildir changes.
Never logs codes or query strings.
"""
import email
import hashlib
import hmac
import html
import json
import os
import re
import threading
from datetime import datetime, timezone
from email import policy
from email.utils import getaddresses, parsedate_to_datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

MAILDIR = os.environ.get("MAILAPI_MAILDIR", "/var/mail/vhosts/example.com/mailbox/Maildir")
TOKEN_FILE = os.environ.get("MAILAPI_TOKEN_FILE", "/root/mailapi-token.txt")
BIND = ("127.0.0.1", int(os.environ.get("MAILAPI_PORT", "8090")))
FINDER_BIND = ("127.0.0.1", int(os.environ.get("CODE_FINDER_PORT", "8091")))
BODY_LIMIT = 8000

_lock = threading.Lock()
_cache = {"sig": None, "items": []}  # items: list of dicts, newest first


def _files():
    out = []
    for sub in ("cur", "new"):
        d = os.path.join(MAILDIR, sub)
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for n in names:
            p = os.path.join(d, n)
            try:
                st = os.stat(p)
            except OSError:
                continue
            out.append((st.st_mtime, st.st_size, p))
    out.sort(reverse=True)
    return out


def _decode_hdr(msg, name):
    v = msg.get(name, "")
    return str(v).strip() if v else ""


def _parse_date(s, fallback_ts):
    try:
        dt = parsedate_to_datetime(s)
        if dt is not None:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
    except Exception:
        pass
    return datetime.fromtimestamp(fallback_ts, tz=timezone.utc)


def index():
    files = _files()
    sig = (len(files), files[0][0] if files else 0, sum(f[1] for f in files))
    with _lock:
        if _cache["sig"] == sig:
            return _cache["items"]
        items = []
        for mtime, size, path in files:
            try:
                with open(path, "rb") as fh:
                    msg = email.message_from_binary_file(fh, policy=policy.default)
            except Exception:
                continue
            mid = _decode_hdr(msg, "Message-ID").strip("<> ")
            if not mid:
                mid = hashlib.sha1(os.path.basename(path).split(":")[0].encode()).hexdigest()
            to = ", ".join(
                filter(None, [_decode_hdr(msg, h) for h in ("To", "Cc")])
            )
            rcpt_headers = [
                _decode_hdr(msg, h)
                for h in ("To", "Cc", "Delivered-To", "X-Original-To")
            ]
            rcpts = " ".join(filter(None, rcpt_headers)).lower()
            rcpt_set = {
                addr.strip().lower()
                for _name, addr in getaddresses(rcpt_headers)
                if addr and "@" in addr
            }
            # Delivered-To / X-Original-To are sometimes bare addresses that
            # getaddresses already handles; also keep whole-header values.
            for h in rcpt_headers:
                v = h.strip().strip("<>").lower()
                if "@" in v and " " not in v and "," not in v:
                    rcpt_set.add(v)
            dt = _parse_date(_decode_hdr(msg, "Date"), mtime)
            items.append(
                {
                    "id": mid,
                    "date": dt.isoformat(),
                    "_ts": dt.timestamp(),
                    "from": _decode_hdr(msg, "From"),
                    "to": to,
                    "subject": _decode_hdr(msg, "Subject"),
                    "_rcpts": rcpts,
                    "_rcpt_set": rcpt_set,
                    "_path": path,
                    "_mtime": mtime,
                }
            )
        items.sort(key=lambda x: (x["_ts"], x["_mtime"]), reverse=True)
        _cache["sig"] = sig
        _cache["items"] = items
        return items


def public(item):
    return {k: item[k] for k in ("id", "date", "from", "to", "subject")}


def body_text(item):
    try:
        with open(item["_path"], "rb") as fh:
            msg = email.message_from_binary_file(fh, policy=policy.default)
    except Exception:
        return ""
    plain, htmlpart = [], []
    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        ctype = part.get_content_type()
        if ctype not in ("text/plain", "text/html"):
            continue
        try:
            text = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True) or b""
            text = payload.decode("utf-8", "replace")
        (plain if ctype == "text/plain" else htmlpart).append(text)
    if plain:
        return "\n".join(plain).strip()
    if htmlpart:
        text = re.sub(r"(?is)<(script|style).*?</\1>", " ", htmlpart[0])
        text = re.sub(r"(?s)<[^>]+>", " ", text)
        return re.sub(r"[ \t]+", " ", html.unescape(text)).strip()
    return ""


def match(item, recipient=None, subject=None, sender=None):
    if recipient and recipient.lower() not in item["_rcpts"]:
        return False
    if subject and subject.lower() not in item["subject"].lower():
        return False
    if sender and sender.lower() not in item["from"].lower():
        return False
    return True


KEYWORDS = ("code", "verification", "verify", "otp", "passcode", "pin",
            "کد", "تایید", "تأیید", "رمز")


def extract_code(subject, body):
    text = subject + "\n" + body
    candidates = []  # (score, code)
    # grouped codes like 123 456 / 123-456
    for m in re.finditer(r"(?<!\d)(\d{3})[\s-](\d{3})(?!\d)", text):
        candidates.append((m.start(), m.group(1) + m.group(2)))
    for m in re.finditer(r"(?<!\d)(\d{4,8})(?!\d)", text):
        candidates.append((m.start(), m.group(1)))
    if not candidates:
        return None
    lower = text.lower()

    def score(pos_code):
        pos, code = pos_code
        s = 0
        if len(code) == 6:
            s += 40
        elif len(code) in (5, 7):
            s += 20
        elif len(code) == 4:
            s += 10
        window = lower[max(0, pos - 80): pos + 80]
        if any(k in window for k in KEYWORDS):
            s += 50
        if pos < len(subject):
            s += 5
        if len(code) == 4 and 1900 <= int(code) <= 2100:
            s -= 30  # likely a year
        return s

    return max(candidates, key=score)[1]


def read_token():
    try:
        with open(TOKEN_FILE) as fh:
            return fh.read().strip()
    except OSError:
        return ""


def codes_for_recipient(recipient, limit=10):
    """Newest codes for one exact recipient address (case-insensitive)."""
    wanted = (recipient or "").strip().lower()
    if not wanted or "@" not in wanted:
        return []
    out = []
    scanned = 0
    for item in index():
        if wanted not in item.get("_rcpt_set", set()):
            continue
        scanned += 1
        if scanned > 500:
            break
        code = extract_code(item["subject"], body_text(item))
        if not code:
            continue
        out.append(
            {
                "code": code,
                "recipient": wanted,
                "sender": item["from"],
                "subject": item["subject"],
                "date": item["date"],
            }
        )
        if len(out) >= limit:
            break
    return out


FINDER_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Code Finder</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0;
         padding: 32px 16px; display: flex; justify-content: center; }
  main { width: 100%; max-width: 640px; }
  h1 { font-size: 28px; margin: 0 0 6px; }
  .sub { opacity: .75; margin: 0 0 24px; }
  .row { display: flex; gap: 10px; }
  input { flex: 1; min-width: 0; font-size: 17px; padding: 12px 14px;
          border: 1px solid #8888; border-radius: 10px; background: transparent; color: inherit; }
  button { font-size: 16px; padding: 12px 20px; border: 0; border-radius: 10px;
           background: #2563eb; color: #fff; cursor: pointer; }
  button.secondary { background: #64748b; }
  #status { min-height: 22px; margin: 14px 2px; opacity: .85; }
  #latest { display: none; text-align: center; padding: 24px 12px; border: 1px solid #8886;
            border-radius: 14px; margin-bottom: 22px; }
  #code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 56px;
          font-weight: 700; letter-spacing: 6px; margin: 6px 0 10px; word-break: break-all; }
  .meta { opacity: .8; font-size: 14px; overflow-wrap: anywhere; }
  h2 { font-size: 17px; margin: 0 0 10px; }
  ul { list-style: none; padding: 0; margin: 0; }
  li { display: flex; gap: 14px; align-items: baseline; padding: 10px 4px;
       border-top: 1px solid #8884; }
  li .c { font-family: ui-monospace, Menlo, monospace; font-size: 20px; font-weight: 700;
          letter-spacing: 2px; min-width: 110px; }
  li .m { opacity: .8; font-size: 13px; overflow-wrap: anywhere; }
</style>
</head>
<body>
<main>
  <h1>Code Finder</h1>
  <p class="sub">Enter the email address you registered with. The newest code sent to it will appear here.</p>
  <div class="row">
    <input id="email" type="email" placeholder="name@example.com" autocomplete="off" spellcheck="false">
    <button id="find" type="button">Find</button>
  </div>
  <p id="status"></p>
  <section id="latest">
    <div class="meta">Latest code</div>
    <div id="code"></div>
    <button id="copy" class="secondary" type="button">Copy</button>
    <p class="meta" id="latest-meta"></p>
  </section>
  <h2 id="recent-title" style="display:none">Recent codes for this address</h2>
  <ul id="recent"></ul>
</main>
<script>
"use strict";
const emailEl = document.getElementById("email");
const statusEl = document.getElementById("status");
const latestEl = document.getElementById("latest");
const codeEl = document.getElementById("code");
const metaEl = document.getElementById("latest-meta");
const recentTitle = document.getElementById("recent-title");
const recentEl = document.getElementById("recent");
let timer = null, deadline = 0, currentCode = "";

function fmtDate(iso) {
  const d = new Date(iso);
  return isNaN(d) ? iso : d.toLocaleString();
}
function render(codes) {
  recentEl.replaceChildren();
  if (!codes.length) {
    latestEl.style.display = "none";
    recentTitle.style.display = "none";
    currentCode = "";
    return;
  }
  const first = codes[0];
  currentCode = first.code;
  codeEl.textContent = first.code;
  metaEl.textContent = "From: " + first.sender + "  |  " + first.subject + "  |  " + fmtDate(first.date);
  latestEl.style.display = "block";
  recentTitle.style.display = "block";
  for (const item of codes) {
    const li = document.createElement("li");
    const c = document.createElement("span"); c.className = "c"; c.textContent = item.code;
    const m = document.createElement("span"); m.className = "m";
    m.textContent = item.sender + "  |  " + item.subject + "  |  " + fmtDate(item.date);
    li.append(c, m);
    recentEl.appendChild(li);
  }
}
async function check() {
  const email = emailEl.value.trim();
  if (!email) { statusEl.textContent = "Enter an email address first."; return; }
  try {
    const r = await fetch("/api/codes?recipient=" + encodeURIComponent(email), {cache: "no-store"});
    const data = await r.json();
    render(data.codes || []);
    if (data.codes && data.codes.length) {
      statusEl.textContent = "Found. Still checking for a newer code for a little while...";
    } else {
      statusEl.textContent = "No code yet for this address. Waiting... checking every 3 seconds.";
    }
  } catch (e) {
    statusEl.textContent = "Could not reach the mail server. Is the VM running?";
  }
  if (Date.now() < deadline) {
    timer = setTimeout(check, 3000);
  } else {
    statusEl.textContent = currentCode ? "Done. Press Find again to keep checking."
                                       : "No code arrived in 2 minutes. Press Find to check again.";
  }
}
function start() {
  if (timer) clearTimeout(timer);
  deadline = Date.now() + 120000;
  statusEl.textContent = "Checking...";
  check();
}
document.getElementById("find").addEventListener("click", start);
emailEl.addEventListener("keydown", (e) => { if (e.key === "Enter") start(); });
document.getElementById("copy").addEventListener("click", async () => {
  if (!currentCode) return;
  try { await navigator.clipboard.writeText(currentCode); statusEl.textContent = "Copied."; }
  catch (e) {
    const ta = document.createElement("textarea");
    ta.value = currentCode; document.body.appendChild(ta);
    ta.select(); document.execCommand("copy"); ta.remove();
    statusEl.textContent = "Copied.";
  }
});
emailEl.focus();
</script>
</body>
</html>
"""


class FinderHandler(BaseHTTPRequestHandler):
    """Code Finder page/API. VM localhost only; reach it via SSH tunnel."""

    def log_message(self, fmt, *args):  # never log paths/queries/codes
        pass

    def _headers(self, content_type, length):
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; connect-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        q = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        if path == "/":
            data = FINDER_PAGE.encode()
            self.send_response(200)
            self._headers("text/html; charset=utf-8", len(data))
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/health":
            data = json.dumps({"ok": True, "service": "code-finder"}).encode()
            self.send_response(200)
            self._headers("application/json; charset=utf-8", len(data))
            self.end_headers()
            self.wfile.write(data)
            return
        if path == "/api/codes":
            recipient = (q.get("recipient") or "").strip()
            if not recipient or "@" not in recipient or len(recipient) > 254:
                data = json.dumps({"error": "enter a valid email address"}).encode()
                self.send_response(400)
                self._headers("application/json; charset=utf-8", len(data))
                self.end_headers()
                self.wfile.write(data)
                return
            try:
                limit = max(1, min(int(q.get("limit", 10)), 20))
            except ValueError:
                limit = 10
            codes = codes_for_recipient(recipient, limit)
            data = json.dumps(
                {"recipient": recipient.lower(), "codes": codes,
                 "latest": codes[0] if codes else None},
                ensure_ascii=False,
            ).encode()
            self.send_response(200)
            self._headers("application/json; charset=utf-8", len(data))
            self.end_headers()
            self.wfile.write(data)
            return
        data = json.dumps({"error": "not found"}).encode()
        self.send_response(404)
        self._headers("application/json; charset=utf-8", len(data))
        self.end_headers()
        self.wfile.write(data)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # never log paths/queries/codes
        pass

    def send_json(self, obj, status=200):
        data = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def authorized(self):
        token = read_token()
        header = self.headers.get("Authorization", "")
        if not token or not header.startswith("Bearer "):
            return False
        return hmac.compare_digest(header[7:].strip(), token)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        q = {k: v[0] for k, v in parse_qs(parsed.query).items()}

        if path == "/health":
            return self.send_json({"ok": True})
        if not self.authorized():
            return self.send_json({"error": "unauthorized"}, 401)

        try:
            limit = max(1, min(int(q.get("limit", 20)), 200))
        except ValueError:
            limit = 20
        items = index()

        if path == "/count":
            return self.send_json({"count": len(items)})

        if path == "/messages":
            hits = [
                public(i)
                for i in items
                if match(i, q.get("recipient"), q.get("subject"), q.get("sender"))
            ][:limit]
            return self.send_json({"messages": hits, "count": len(hits)})

        if path == "/latest":
            for i in items:
                if match(i, q.get("recipient"), q.get("subject"), q.get("sender")):
                    out = public(i)
                    out["body"] = body_text(i)[:BODY_LIMIT]
                    return self.send_json(out)
            return self.send_json({"error": "no message found"}, 404)

        if path == "/search":
            needle = (q.get("q") or "").lower()
            if not needle:
                return self.send_json({"error": "missing q"}, 400)
            hits = []
            for i in items:
                if needle in i["subject"].lower() or needle in body_text(i).lower():
                    hits.append(public(i))
                    if len(hits) >= limit:
                        break
            return self.send_json({"messages": hits, "count": len(hits)})

        if path == "/code":
            try:
                max_age = float(q.get("max_age_minutes", 30))
            except ValueError:
                max_age = 30
            cutoff = datetime.now(timezone.utc).timestamp() - max_age * 60
            for i in items:
                if i["_ts"] < cutoff:
                    break
                if not match(i, q.get("recipient"), None, q.get("sender")):
                    continue
                code = extract_code(i["subject"], body_text(i))
                if code:
                    return self.send_json(
                        {
                            "code": code,
                            "recipient": q.get("recipient") or i["to"],
                            "sender": i["from"],
                            "subject": i["subject"],
                            "date": i["date"],
                        }
                    )
            return self.send_json({"error": "no code found"}, 404)

        return self.send_json({"error": "not found"}, 404)


if __name__ == "__main__":
    ThreadingHTTPServer(BIND, Handler).serve_forever()
