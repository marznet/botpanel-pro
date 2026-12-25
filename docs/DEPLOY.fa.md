# راهنمای استقرار کامل BotPanel Pro

## مراحل سریع

### ۱. آماده‌سازی Cloudflare

1. وارد [dash.cloudflare.com](https://dash.cloudflare.com) شوید.
2. از منوی سمت چپ **Workers & Pages** را انتخاب کنید.
3. اگر تا حالا Worker نساخته‌اید، یک حساب Workers فعال کنید (رایگان است).

### ۲. نصب ابزارها روی کامپیوتر خودتان

```bash
# نصب Node.js اگر ندارید (از سایت nodejs.org)
node -v   # باید ۱۸ یا بالاتر باشد

# نصب wrangler به صورت سراسری (اختیاری)
npm install -g wrangler

# ورود به حساب Cloudflare
npx wrangler login
```

### ۳. آماده‌سازی پروژه

```bash
cd botpanel-pro
npm install
```

### ۴. ساخت KV

```bash
npx wrangler kv:namespace create "BOT_KV"
```

خروجی شبیه این است:

```
{ binding = "BOT_KV", id = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" }
```

همین کار را برای preview هم انجام دهید:

```bash
npx wrangler kv:namespace create "BOT_KV" --preview
```

سپس فایل `wrangler.toml` را باز کنید و idها را جایگزین کنید.

### ۵. Secretها

```bash
npx wrangler secret put BOT_TOKEN
npx wrangler secret put ADMIN_PASSWORD
npx wrangler secret put WEBHOOK_SECRET
```

- **BOT_TOKEN**: توکن کامل از BotFather
- **ADMIN_PASSWORD**: رمز ورود به پنل (مثلاً یک رمز قوی)
- **WEBHOOK_SECRET**: یک رشته تصادفی (می‌توانید از سایت randomkeygen.com بگیرید)

### ۶. دیپلوی

```bash
npm run deploy
```

آدرس نهایی را کپی کنید (مثلاً `https://botpanel-pro.xxx.workers.dev`).

### ۷. تنظیم نهایی در پنل

1. آدرس را در مرورگر باز کنید.
2. با رمزی که در `ADMIN_PASSWORD` گذاشتید وارد شوید.
3. به بخش «اتصال ربات» بروید و وب‌هوک را تنظیم کنید.
4. رمز پنل را از داخل پنل تغییر دهید.

---

## عیب‌یابی رایج

| مشکل | راه‌حل |
|------|--------|
| خطای KV binding | idهای `wrangler.toml` را دوباره چک کنید |
| وب‌هوک تنظیم نمی‌شود | مطمئن شوید Worker دیپلوی شده و آدرس HTTPS است |
| ربات جواب نمی‌دهد | `wrangler tail` را اجرا کنید و لاگ را ببینید |
| ورود به پنل ناموفق | Secret `ADMIN_PASSWORD` را دوباره set کنید |

---

## بروزرسانی بعدی

```bash
git pull
npm install
npm run deploy
```

Secretها حفظ می‌شوند و نیازی به تنظیم مجدد نیست.
