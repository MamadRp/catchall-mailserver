<p align="center"><img src="assets/banner.svg" alt="catchall-mailserver" width="100%"></p>

# صندوق ایمیل Catch-All روی Cloudflare (+ آرشیو اختیاری خانگی)

<p align="center"><img src="assets/logo.svg" alt="logo" width="72"></p>

<p align="center">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
  <img alt="Cloudflare Workers" src="https://img.shields.io/badge/Cloudflare-Workers%20%2B%20D1-orange.svg">
  <img alt="No dependencies" src="https://img.shields.io/badge/dependencies-none-brightgreen.svg">
</p>

**[English version](README.md)**

صندوق ایمیل شخصی برای دامنه خودت: ایمیل به **هر** آدرسی
(`anything@example.com`) داخل یک وب‌میل رمزدار روی Cloudflare می‌افتد؛
بدون VPS، بدون پورت ورودی، بدون سرور خانگی. یک API کوچک جدا آخرین کد
تأیید یک آدرس دقیق را به اتوماسیون خودت می‌دهد. ماشین لینوکسی اختیاری
هم می‌تواند ایمیل‌ها را محلی آرشیو کند.

## معماری

| بخش | کار | دسترسی |
|---|---|---|
| [`cloudflare/mailbox`](cloudflare/mailbox/worker.js) | دریافت catch-all در D1 + وب‌میل | رمز |
| [`cloudflare/code-finder`](cloudflare/code-finder/worker.js) | فقط API: آدرس دقیق ← آخرین کد تأیید همان آدرس | توکن Bearer یا `?key=` |
| [`linux/`](linux/) (اختیاری) | poller + Postfix/Dovecot/Roundcube برای آرشیو محلی | فقط localhost |

mailbox **API ربات ندارد** و متن ایمیل ساده نمایش داده می‌شود؛ لینک‌های
داخل ایمیل عمداً **حذف و غیرقابل کلیک** هستند. ربات فقط با Code Finder
حرف می‌زند که لیست صندوق را نمی‌بیند و ایمیل نمی‌خواند.

## امکانات

- هر آدرسی بساز؛ همه در یک صندوق، با فیلتر گیرنده و جستجو.
- وب‌میل انگلیسی: خوانده‌شده/ستاره، پیوست با دانلود امن، کد تأیید
  درشت با *Copy & delete*. ارسال تا وصل کردن binding به نام
  `send_email` خاموش است (`501`).
- Code Finder با `wait` منتظر کد می‌ماند و با `delete=1` ایمیل را بعد
  از تحویل کد پاک می‌کند. فقط گیرنده دقیق.
- نگه‌داری: ۷ روز / حداکثر ۲۰۰۰ ایمیل جدید. سقف حجم خام حدود
  ۱٫۴ مگابایت؛ بزرگ‌تر خطای موقت می‌گیرد.
- پارس MIME بدون وابستگی (multipart، base64، quoted-printable،
  موضوع RFC 2047).
- آرشیو لینوکسی با HTTPS خروجی؛ پشت NAT/CGNAT کار می‌کند و ماشین
  می‌تواند خاموش باشد.

## نصب

پیش‌نیاز: دامنه روی Cloudflare (پلن رایگان کافی است).

۱. دیتابیس D1 بساز (مثلاً `mail-inbox`) و
[`cloudflare/schema.sql`](cloudflare/schema.sql) را اجرا کن.

۲. سه مقدار بلند تصادفی بساز؛ فقط هش SHA-256 آن‌ها داخل کد می‌رود:

```bash
openssl rand -hex 32
printf %s 'YOUR_LONG_PASSWORD' | sha256sum
```

در `cloudflare/mailbox/worker.js` هش رمز وب‌میل و هش secret poller را
جای placeholderها بگذار و `DOMAIN` و From پیش‌فرض را دامنه خودت کن.
در `cloudflare/code-finder/worker.js` هش توکن ربات را بگذار.
رمز خام و فایل پرشده را commit نکن (`.gitignore` کنارشان می‌گذارد).

۳. هر دو Worker را دیپلوی کن:

```bash
cd cloudflare/mailbox
cp wrangler.toml.example wrangler.toml   # database_id را پر کن
npx wrangler deploy
cd ../code-finder
cp wrangler.toml.example wrangler.toml   # همان database_id
npx wrangler deploy
```

۴. Email Routing را فعال کن؛ اول با یک آدرس تستی، بعد catch-all را به
Worker mailbox بده.

۵. بررسی: `/health` روی mailbox باید `{"ok":true}` بدهد. ایمیل تستی
به آدرس ساختگی بفرست و در وب‌میل ببین. Code Finder:

```bash
curl -H "Authorization: Bearer YOUR_ROBOT_TOKEN" \
  "https://<code-finder-worker>/api/code?to=test@example.com&wait=25&delete=1"
```

اتوماسیون بدون هدر می‌تواند `&key=YOUR_ROBOT_TOKEN` استفاده کند؛ کل
لینک secret است.

۶. آرشیو اختیاری: [`linux/config/`](linux/config/)،
[`linux/poller/`](linux/poller/)، [`linux/mail-api/`](linux/mail-api/).
Roundcube فقط localhost بماند.

## تنظیمات

| تنظیم | کجا | معنی |
|---|---|---|
| `DOMAIN` | `cloudflare/mailbox/worker.js` | دامنه تو (به جای `example.com`) |
| `UI_PASSWORD_SHA256` | Worker mailbox | هش رمز وب‌میل |
| `PULL_TOKEN_SHA256` | Worker mailbox | هش secret poller لینوکسی |
| `AI_API_TOKEN_SHA256` | Worker code-finder | هش توکن ربات |
| `database_id` | هر دو `wrangler.toml` | شناسه D1 تو (commit نکن) |
| نگه‌داری | ثابت‌های mailbox | ۷ روز، حداکثر ۲۰۰۰ ایمیل |

## ساختار مخزن

```text
cloudflare/   schema + mailbox + code-finder (+ تست‌ها)
linux/        آرشیو محلی اختیاری
examples/     مثال curl و پرامپت اتوماسیون
assets/       لوگو و بنر
```

## پرسش‌های رایج

**سرور خانگی لازم است؟** نه؛ دریافت، وب‌میل و API کد کامل روی
Cloudflare هستند. لینوکس فقط آرشیو اختیاری است.

**ربات می‌تواند صندوق را بخواند؟** نه. mailbox API ربات ندارد و Code
Finder فقط آخرین کد یک گیرنده دقیق را با توکن می‌دهد.

**چرا لینک‌های ایمیل کلیک نمی‌شوند؟** انتخاب امنیتی عمدی است: متن ساده
نمایش داده می‌شود و آدرس لینک حذف می‌شود.

**ارسال ایمیل؟** پیش‌فرض نه؛ binding ارسال یا سرویس ارسال لازم است.

## امنیت

- فقط `/health` و فرم ورود عمومی‌اند؛ خطاها وجود ایمیل/کد را لو نمی‌دهند.
- کوکی نشست HttpOnly/Secure/SameSite=Strict و HMAC؛ ضد CSRF با هدر
  `X-Requested-With: fetch`.
- رمز بلند تصادفی بگذار؛ هش SHA-256 سریع است و کلید امضای نشست هم
  هست. اگر کد دیپلوی لو رفت رمز را عوض کن.
- HTML ایمیل اجرا نمی‌شود؛ پیوست همیشه فایل دانلود می‌شود.
- توکن داخل لینک ممکن است لو برود؛ Bearer بهتر است.
- توکن‌های API اکانت Cloudflare را محدود نگه دار و اضافه‌ها را پاک کن.
- ارسال درست سرویس ارسال با SPF/DKIM/DMARC می‌خواهد.

## تست

```bash
node cloudflare/mailbox/test.mjs
node cloudflare/code-finder/test.mjs
```

## محدودیت‌ها

IMAP/SMTP نیست؛ سقف حجم حدود ۱٫۴ مگابایت؛ محدودیت پلن رایگان D1؛
یک صندوق مشترک با فیلتر گیرنده؛ سیل catch-all می‌تواند قدیمی‌ها را از
سقف ۲۰۰۰تایی بیرون بیندازد.

## لایسنس

MIT — [LICENSE](LICENSE)
