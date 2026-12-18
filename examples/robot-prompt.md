# Example automation prompt

Replace the email and token placeholders with your own values. Keep the
filled-in version private — the link contains your Code Finder token.

```text
Please sign in for me.

MY EMAIL: signup-123456@example.com

Use exactly the email above everywhere. Do not invent or change it.

1. Open the sign-in page and enter MY EMAIL.
   A 6-digit verification code will be sent to that address.
2. Open this link in a new tab, replacing YOUR_EMAIL with MY EMAIL
   exactly as written and leaving the rest unchanged:

   https://<code-finder-worker>/api/code?to=YOUR_EMAIL&wait=25&delete=1&key=YOUR_ROBOT_TOKEN

   The page returns JSON like {"code":"123456", ...}.
   If it returns {"error":"no code found"}, wait 10 seconds and retry,
   up to 5 times.
3. Enter the code, finish sign-in, and report whether it worked and any
   error message exactly as shown.
```
