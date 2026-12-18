#!/usr/bin/env python3
"""Pull raw mail from Cloudflare Worker (/pull + /ack) in parallel batches and
deliver to the local catch-all mailbox. Remote copy is ack-deleted only after
successful local delivery. Dedupe by Message-ID / content hash (sqlite).
Idle-safe: backend=none or placeholder worker_url exits 0 doing nothing.
Config: /root/mailpoller.conf (600). Previous poller backed up in VM as
/usr/local/lib/mailpoller/mailpoller.py.pre-worker-pull
"""
import base64, configparser, hashlib, json, os, smtplib, sqlite3, sys, threading, time
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
from email import policy
from email.parser import BytesParser

CONF = "/root/mailpoller.conf"
DB = "/var/lib/mailpoller/dedupe.db"
_lock = threading.Lock()

def load():
    c = configparser.ConfigParser()
    c.read(CONF)
    return c["mailpoller"] if c.has_section("mailpoller") else {}

def _con():
    os.makedirs(os.path.dirname(DB), exist_ok=True)
    con = sqlite3.connect(DB, timeout=30)
    con.execute("CREATE TABLE IF NOT EXISTS seen(k TEXT PRIMARY KEY, ts INTEGER)")
    return con

def dedupe_seen(key):
    with _lock:
        con = _con()
        hit = con.execute("SELECT 1 FROM seen WHERE k=?", (key,)).fetchone() is not None
        con.close(); return hit

def dedupe_add(key):
    with _lock:
        con = _con()
        con.execute("INSERT OR IGNORE INTO seen VALUES(?,?)", (key, int(time.time())))
        con.commit(); con.close()

def deliver(raw, cfg):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    rcpt = cfg.get("deliver_to", "mailbox@example.com")
    sender = str(msg.get("From", "poller@localhost")).split("<")[-1].strip(" >") or "poller@localhost"
    if "@" not in sender:
        sender = "poller@localhost"
    with smtplib.SMTP("127.0.0.1", 25, timeout=60) as s:
        s.sendmail(sender, [rcpt], raw)

def dedupe_key(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    return str(msg.get("Message-ID") or hashlib.sha256(raw).hexdigest())

class WorkerPullBackend:
    """GET {worker_url}/pull?limit=N  -> [{id,recipient,sender,raw_b64,received_at}]
       POST {worker_url}/ack {ids:[...]} -> marks synced (cloud copy kept until retention)
       Auth: Authorization: Bearer <pull_secret>"""
    def __init__(self, cfg):
        self.base = cfg["worker_url"].strip().rstrip("/")
        self.secret = cfg["pull_secret"].strip()
    def _req(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers={"Authorization": f"Bearer {self.secret}",
                     "Content-Type": "application/json",
                     "User-Agent": "mailpoller/1.0"})
        with urllib.request.urlopen(req, timeout=120) as r:
            return json.loads(r.read().decode() or "null")
    def pull(self, limit):
        rows = self._req("GET", f"/pull?limit={int(limit)}")
        return rows if isinstance(rows, list) else []
    def ack(self, ids):
        if not ids:
            return 0
        return int(self._req("POST", "/ack", {"ids": ids}).get("deleted", 0))

def run_worker_pull(cfg):
    url = cfg.get("worker_url", "").strip()
    secret = cfg.get("pull_secret", "").strip()
    if not url or "PLACEHOLDER" in url or not secret or "PLACEHOLDER" in secret:
        print("mailpoller: worker_url/pull_secret not filled, idle")
        return 0
    backend = WorkerPullBackend(cfg)
    batch = min(int(cfg.get("batch_size", "500")), 500)
    workers = int(cfg.get("parallel", "20"))
    total_ok = total_err = total_ack = rounds = 0
    while True:
        rounds += 1
        rows = backend.pull(batch)
        print(f"mailpoller: round={rounds} pulled={len(rows)}")
        if not rows:
            break
        def handle(row):
            raw = base64.b64decode(row["raw_b64"])
            key = dedupe_key(raw)
            if not dedupe_seen(key):
                deliver(raw, cfg)
                dedupe_add(key)
            return row["id"]
        done_ids, err = [], 0
        with ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(handle, r): r.get("id") for r in rows}
            for fut, rid in futs.items():
                try:
                    done_ids.append(fut.result())
                except Exception as e:
                    err += 1
                    print(f"mailpoller error id={rid}: {e}", file=sys.stderr)
        acked = backend.ack(done_ids) if done_ids else 0
        total_ok += len(done_ids); total_err += err; total_ack += acked
        print(f"mailpoller: round={rounds} delivered={len(done_ids)} acked={acked} errors={err}")
        if err and not done_ids:
            break  # avoid hot loop on total failure; timer will retry
        if len(rows) < batch:
            break
    print(f"mailpoller: total delivered={total_ok} acked={total_ack} errors={total_err}")
    return 0 if total_err == 0 else 1

def main():
    cfg = load()
    backend_name = cfg.get("backend", "none").strip().lower()
    if backend_name in ("", "none"):
        print("mailpoller: backend=none, idle (fill /root/mailpoller.conf to enable)")
        return 0
    if backend_name == "worker-pull":
        return run_worker_pull(cfg)
    print(f"mailpoller: unknown backend {backend_name!r}, idle")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
