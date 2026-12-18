# Contributing

Thanks for helping improve catchall-mailserver.

## Ground rules

- **Never commit secrets or personal data.** No real domains, account or
  database IDs, tokens, passwords, password/token hashes, email addresses,
  IP addresses, or deploy files. Use `example.com` and `REPLACE_WITH_...`
  placeholders everywhere.
- Keep the two Workers separated: the mailbox must not gain a robot API,
  and the Code Finder must not gain inbox browsing.
- Message bodies stay plain text with links stripped.
- No new runtime dependencies without a strong reason; the Workers are
  intentionally dependency-free.

## Before opening a pull request

```bash
node cloudflare/mailbox/test.mjs
node cloudflare/code-finder/test.mjs
python3 -m py_compile linux/poller/mailpoller.py linux/mail-api/mailapi.py
```

Add or update tests for behavior changes, and update both READMEs
(`README.md` and `README.fa.md`) when setup or behavior changes.
