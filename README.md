<p align="center"><img src="assets/banner.svg" alt="catchall-mailserver" width="100%"></p>

# Catch-All Mailserver on Cloudflare (+ optional home archive)

<p align="center">
  <img src="assets/logo.svg" alt="logo" width="72">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="Cloudflare Workers" src="https://img.shields.io/badge/Cloudflare-Workers%20%2B%20D1-orange.svg">
  <img alt="No dependencies" src="https://img.shields.io/badge/dependencies-none-brightgreen.svg">
  <img alt="Tests" src="https://img.shields.io/badge/tests-node%20test.mjs-informational.svg">
</p>

**[نسخه فارسی](README.fa.md)**

A personal catch-all mailbox for your own domain: mail to **any** address
(`anything@example.com`) lands in one password-protected webmail that runs
entirely on Cloudflare — no VPS, no inbound ports, no home server required.
A separate tiny API lets your own automation fetch the latest verification
code for one exact address. An optional Linux VM can archive mail locally.

Built for receiving verification codes and
account mail on unlimited addresses you invent on the spot.

## Architecture

```mermaid
flowchart LR
    S[Sender] --> ER[Cloudflare Email Routing<br/>catch-all *@example.com]
    ER --> MB[Worker: mailbox<br/>cloudflare/mailbox]
    MB --> D1[(D1 database<br/>raw mail, 7 days / newest 2000)]
    MB --> UI[Password webmail<br/>search · filter · attachments]
    CF[Worker: code-finder<br/>cloudflare/code-finder] --> D1
    CF --> API[Robot API<br/>email in → code out]
    VM[Optional Linux VM] -->|outbound HTTPS pull/ack| MB
    VM --> P[Postfix + Dovecot + Roundcube<br/>local archive]
```

Three pieces, deliberately separated:

| Piece | Job | Access |
|---|---|---|
| [`cloudflare/mailbox`](cloudflare/mailbox/worker.js) | Receives catch-all mail into D1, serves the webmail UI | Password login |
| [`cloudflare/code-finder`](cloudflare/code-finder/worker.js) | API-only: given one exact recipient, returns its latest verification code | Token (Bearer header or `?key=`) |
| [`linux/`](linux/) (optional) | Poller + Postfix/Dovecot/Roundcube archive on your own machine | Localhost only |

The mailbox has **no robot API**, and message bodies are shown as plain
text — links inside mail (e.g. "Confirm you're human" buttons) are
**stripped, not clickable**, by design. Robots only ever talk to the
Code Finder, which cannot list or read the inbox.

## Features

- **Catch-all**: invent addresses freely (`signup-482913@example.com`);
  everything arrives in one inbox, filterable by recipient.
- **Webmail**: English UI, search, recipient filter, unread/starred,
  attachments (safe download), verification code shown large with
  *Copy & delete*. Compose/Reply included; sending stays disabled
  (`501 sending_not_enabled`) until you add a `send_email` binding.
- **Code Finder API**: `GET /api/code?to=ADDR&wait=25&delete=1` waits for
  the code to arrive, returns JSON, optionally deletes the message.
  Exact-recipient match only — a code for another address is never returned.
- **Retention**: mail older than 7 days is deleted; at most the newest
  2,000 messages are kept. Raw size cap ~1.4 MB (D1 row limit); oversize
  mail is temp-rejected so the sender retries.
- **No dependencies**: pure-JS MIME parsing (multipart, base64,
  quoted-printable, RFC 2047 subjects incl. non-Latin scripts).
- **Optional local archive**: a VM poller pulls new mail over outbound
  HTTPS (works behind NAT/CGNAT, VM can be off — mail waits in D1) into
  Postfix/Dovecot, with Roundcube webmail and a localhost code API.
  `ack` only marks messages synced; the Cloudflare copy follows retention.

## Setup

Prerequisite: a domain on Cloudflare (free plan is enough).

### 1. D1 database

Create a D1 database (e.g. `mail-inbox`) and apply
[`cloudflare/schema.sql`](cloudflare/schema.sql).

### 2. Secrets (hashes only in code)

Generate three long random values and keep them somewhere safe; only
their SHA-256 hashes go into the Workers:

```bash
openssl rand -hex 32                 # pull secret (Linux poller) / robot token
printf %s 'YOUR_LONG_PASSWORD' | sha256sum   # hash for the code
```

- In `cloudflare/mailbox/worker.js` replace `REPLACE_WITH_SHA256_HEX`
  (UI password hash) and `REPLACE_WITH_PULL_TOKEN_SHA256_HEX`
  (poller secret hash). Also change `const DOMAIN = "example.com"` and
  the default From address to your domain.
- In `cloudflare/code-finder/worker.js` replace
  `REPLACE_WITH_AI_TOKEN_SHA256_HEX` (robot token hash).

Never commit the filled-in files or the raw secrets — see `.gitignore`
(`*.deploy.js`, `wrangler.toml`, token/password files are excluded).
Keep a private deploy copy outside git, or inject hashes at deploy time.

### 3. Deploy both Workers

```bash
cd cloudflare/mailbox
cp wrangler.toml.example wrangler.toml   # fill database_id
npx wrangler deploy

cd ../code-finder
cp wrangler.toml.example wrangler.toml   # same database_id
npx wrangler deploy
```

### 4. Email Routing

Enable Email Routing for the domain, test with one address rule pointing
to the mailbox Worker, then switch the **catch-all** rule to it.

### 5. Verify

- `GET https://<mailbox-worker>/health` → `{"ok":true}`
- Open the mailbox Worker URL, log in, send yourself a test mail to a
  made-up address, watch it arrive.
- Code Finder:
  ```bash
  curl -H "Authorization: Bearer YOUR_ROBOT_TOKEN" \
    "https://<code-finder-worker>/api/code?to=test@example.com&wait=25&delete=1"
  ```
  Browser-only automation that cannot set headers can use
  `?to=test@example.com&wait=25&delete=1&key=YOUR_ROBOT_TOKEN` instead.
  Treat that full link as a secret: anyone holding it can read/delete codes.

### 6. Optional Linux archive

See [`linux/`](linux/): Postfix/Dovecot notes in
[`linux/config/`](linux/config/), poller in
[`linux/poller/`](linux/poller/) (systemd timer, 30 s), localhost mail
API in [`linux/mail-api/`](linux/mail-api/). Roundcube stays localhost-only
(reach it via SSH tunnel), never expose it directly.

## Configuration reference

| Setting | Where | Meaning |
|---|---|---|
| `DOMAIN` | `cloudflare/mailbox/worker.js` | Your domain (replace `example.com`) |
| `UI_PASSWORD_SHA256` | mailbox Worker | SHA-256 hash of the webmail password |
| `PULL_TOKEN_SHA256` | mailbox Worker | SHA-256 hash of the Linux poller secret |
| `AI_API_TOKEN_SHA256` | code-finder Worker | SHA-256 hash of the robot token |
| `database_id` | both `wrangler.toml` files | Your D1 database ID (never commit it) |
| `worker_url`, `pull_secret`, `deliver_to` | `/root/mailpoller.conf` (600) | Optional Linux archive settings |
| Retention | mailbox Worker constants | 7 days, newest 2,000 messages |

## Repository layout

```text
cloudflare/
  schema.sql              D1 table
  mailbox/                receiving Worker + password webmail + tests
  code-finder/            API-only robot code lookup + tests
linux/                    optional local archive (poller, mail API, config)
examples/                 curl + automation prompt examples
assets/                   logo and banner
```

## FAQ

**Do I need a server at home?** No. Receiving, webmail, and the code API
run entirely on Cloudflare. The Linux part is an optional archive.

**Can robots read my inbox?** No. The mailbox has no robot API. The Code
Finder only returns the latest code for one exact recipient, with a token.

**Why are links in mail not clickable?** Deliberate safety choice: bodies
render as plain text and link URLs are stripped, so confirmation links
cannot be clicked from the webmail. Use the original service flow instead.

**Can I send mail?** Not by default. Add a `send_email` binding after
enabling Email Sending, or connect a sending service to the domain.

**What happens if the Linux machine is off?** Nothing bad: mail stays in
D1 under the retention policy and the poller archives it when it returns.

## Security notes

- Only public routes are `/health` and the login form; errors never reveal
  whether a message/code exists. Constant-time secret comparison.
- Session cookie: HttpOnly, Secure, SameSite=Strict, HMAC-signed, ≤7 days.
  Mutations also require an `X-Requested-With: fetch` header (CSRF).
- Login rate limiting is per-isolate memory — it slows guessing, it does
  not replace a long random password. The password hash is fast unsalted
  SHA-256 and doubles as the session signing key: if your deployed Worker
  code leaks, rotate the password (changing it invalidates all sessions).
- Mail HTML is never executed; bodies render as text, links stripped.
  Attachments always download as `application/octet-stream`.
- CSP, frame denial, nosniff, no-referrer, no-store on UI/API responses.
  SQL uses bound parameters only. Secrets/codes are never logged.
- Code Finder token in a `?key=` link can leak via logs/history; prefer
  the Bearer header where possible, rotate the token if a link leaks.
- Keep Cloudflare account API tokens minimal and delete unused ones —
  anyone with account access can read the D1 mail store.
- This is receiving-first. Sending needs a proper sending service
  (SPF/DKIM/DMARC); a home IP will be bounced by big providers.

## Tests

```bash
node cloudflare/mailbox/test.mjs
node cloudflare/code-finder/test.mjs
```

Mock-D1 tests cover receiving, retention, login/rate-limit, MIME parsing,
code extraction, search/filter, attachments, XSS safety, link stripping,
robot-API absence in the mailbox, and Code Finder auth/wait/delete.

Reference deployment results: 1,000-message burst stored with
0 missing; real external mail verified end-to-end in webmail and via
Code Finder (including key-in-link mode); sending disabled by default.

## Limitations

- Not an IMAP/SMTP server (impossible on Workers) — webmail + API only.
- ~1.4 MB raw message cap; D1 free-tier limits apply (500 MB/database).
- One shared inbox for all addresses; filtering is by recipient.
- Catch-all flooding can push older mail past the 2,000-message cap.

## License

MIT — see [LICENSE](LICENSE).
