# Example API calls

```bash
# Mailbox health (public, reveals nothing)
curl https://<mailbox-worker>/health

# Code Finder health (token required)
curl -H "Authorization: Bearer YOUR_ROBOT_TOKEN" \
  https://<code-finder-worker>/api/health

# Wait up to 25s for the latest code for one exact address, then delete it
curl -H "Authorization: Bearer YOUR_ROBOT_TOKEN" \
  "https://<code-finder-worker>/api/code?to=signup-123456@example.com&wait=25&delete=1"

# Browser-only automation (cannot set headers): key in the link.
# Treat the full link as a secret.
# https://<code-finder-worker>/api/code?to=signup-123456@example.com&wait=25&delete=1&key=YOUR_ROBOT_TOKEN
```

Successful response:

```json
{"code":"123456","to":"signup-123456@example.com","from":"noreply@service.example","received_at":1700000000}
```
