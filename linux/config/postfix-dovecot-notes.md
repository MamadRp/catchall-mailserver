# Postfix + Dovecot configuration notes (example.com)

The mailbox VM only ever receives mail from the local poller over
`127.0.0.1:25`, so Postfix does not need to face the internet at all.
Key settings used in the reference setup (adapt paths/names):

## Postfix (`/etc/postfix/main.cf`, relevant lines)

```ini
myhostname = mail.example.com
mydomain = example.com
myorigin = $mydomain
inet_interfaces = loopback-only
mydestination = localhost
virtual_mailbox_domains = example.com
virtual_mailbox_base = /var/mail/vhosts
virtual_mailbox_maps = hash:/etc/postfix/vmailbox
virtual_alias_maps = hash:/etc/postfix/virtual
virtual_minimum_uid = 100
virtual_uid_maps = static:5000
virtual_gid_maps = static:5000
message_size_limit = 26214400
```

`/etc/postfix/vmailbox` — one real mailbox:

```
mailbox@example.com    example.com/mailbox/Maildir/
```

`/etc/postfix/virtual` — catch-all: every address at the domain lands in
the one mailbox (original recipient stays in the `To:`/`Delivered-To:`
headers, which is how the Mail API finds codes per address):

```
@example.com    mailbox@example.com
```

Then: `postmap /etc/postfix/vmailbox /etc/postfix/virtual` and restart
Postfix. Create the Maildir owner first, e.g. a `vmail` user/group with
uid/gid 5000 owning `/var/mail/vhosts`.

## Dovecot

- IMAP on `127.0.0.1:143` only (Roundcube talks to it locally).
- Mail location: `maildir:/var/mail/vhosts/%d/%n/Maildir`
- One virtual user `mailbox@example.com` with a password hash in a passwd
  file (e.g. `/etc/dovecot/users`, mode 600, `doveadm pw -s SHA512-CRYPT`).
- Full-text search (FTS) plugin enabled so searching thousands of mails
  stays instant.

Exact package names vary by Ubuntu release; install `postfix`, `dovecot-imapd`
(and the FTS plugin package) and merge the settings above into the distro
defaults rather than replacing whole config files blindly.
