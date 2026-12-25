/**
 * BotPanel Pro — Advanced Telegram Bot Admin Panel
 * Runs entirely on Cloudflare Workers + KV
 * Features: Admin dashboard, menu builder, shop, users, broadcast, stats, mini-app, multi-lang
 */

import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';

const app = new Hono();

// ====================== HELPERS ======================
const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { 'Content-Type': 'application/json; charset=utf-8' }
});

async function kvGet(env, key, fallback = null) {
  try {
    const v = await env.BOT_KV.get(key, 'json');
    return v ?? fallback;
  } catch {
    return fallback;
  }
}

async function kvPut(env, key, value) {
  await env.BOT_KV.put(key, JSON.stringify(value));
}

async function kvDelete(env, key) {
  await env.BOT_KV.delete(key);
}

function generateId() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}

function hashPassword(pw) {
  // Simple hash for demo — replace with better in production (WebCrypto)
  let h = 0;
  for (let i = 0; i < pw.length; i++) {
    h = ((h << 5) - h) + pw.charCodeAt(i);
    h |= 0;
  }
  return 'h' + Math.abs(h).toString(16);
}

async function isAuthenticated(c) {
  const token = getCookie(c, 'bp_session') || c.req.header('X-Panel-Token');
  if (!token) return false;
  const session = await kvGet(c.env, `session:${token}`);
  return !!session;
}

async function requireAuth(c, next) {
  if (!(await isAuthenticated(c))) {
    return c.json({ error: 'Unauthorized', message: 'لطفاً وارد شوید' }, 401);
  }
  await next();
}

// Telegram API helper
async function tg(env, method, body = {}) {
  const token = env.BOT_TOKEN;
  if (!token) throw new Error('BOT_TOKEN not set');
  const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  return res.json();
}

// ====================== DEFAULT DATA ======================
const DEFAULT_SETTINGS = {
  botName: 'ربات من',
  botUsername: '',
  startMessage: 'سلام! به ربات خوش آمدید 👋\nاز منوی زیر استفاده کنید.',
  helpMessage: 'راهنمای ربات\n/start - شروع\n/help - راهنما',
  lang: 'fa',
  forceJoin: false,
  forceJoinChannels: [],
  welcomePhoto: null,
  maintenance: false,
  maintenanceMessage: 'ربات در حال بروزرسانی است. لطفاً بعداً مراجعه کنید.',
  currency: 'تومان',
  supportUsername: '',
  updatedAt: null
};

const DEFAULT_MENUS = [
  {
    id: 'main',
    name: 'منوی اصلی',
    buttons: [
      [{ text: '🛍 فروشگاه', callback: 'shop' }, { text: '👤 پروفایل', callback: 'profile' }],
      [{ text: 'ℹ️ راهنما', callback: 'help' }, { text: '📞 پشتیبانی', callback: 'support' }]
    ]
  }
];

// ====================== MIDDLEWARE ======================
app.use('*', cors({
  origin: '*',
  allowMethods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowHeaders: ['Content-Type', 'X-Panel-Token', 'Authorization']
}));

// ====================== STATIC PANEL ======================
app.get('/', async (c) => {
  return c.html(await getPanelHtml(c.env));
});

app.get('/panel', async (c) => {
  return c.html(await getPanelHtml(c.env));
});

app.get('/portal', async (c) => {
  // Customer Mini App placeholder
  return c.html(getMiniAppHtml());
});

// ====================== AUTH ======================
app.post('/api/login', async (c) => {
  const body = await c.req.json().catch(() => ({}));
  const password = body.password || '';
  const envPass = c.env.ADMIN_PASSWORD || 'botpanel123';
  const storedHash = await kvGet(c.env, 'admin:password_hash');

  let ok = false;
  if (storedHash) {
    ok = storedHash === hashPassword(password);
  } else {
    ok = password === envPass;
  }

  if (!ok) {
    return c.json({ error: 'رمز عبور اشتباه است' }, 401);
  }

  const token = generateId() + generateId();
  await kvPut(c.env, `session:${token}`, {
    createdAt: Date.now(),
    ip: c.req.header('CF-Connecting-IP') || 'unknown'
  });
  // expire after 24h
  await c.env.BOT_KV.put(`session:${token}`, JSON.stringify({ createdAt: Date.now() }), { expirationTtl: 86400 });

  setCookie(c, 'bp_session', token, {
    httpOnly: true,
    secure: true,
    sameSite: 'Lax',
    maxAge: 86400,
    path: '/'
  });

  return c.json({ success: true, token });
});

app.post('/api/logout', async (c) => {
  const token = getCookie(c, 'bp_session');
  if (token) await kvDelete(c.env, `session:${token}`);
  deleteCookie(c, 'bp_session');
  return c.json({ success: true });
});

app.get('/api/me', requireAuth, async (c) => {
  return c.json({ authenticated: true });
});

// ====================== SETTINGS ======================
app.get('/api/settings', requireAuth, async (c) => {
  const settings = await kvGet(c.env, 'settings', DEFAULT_SETTINGS);
  // never expose secrets
  return c.json(settings);
});

app.post('/api/settings', requireAuth, async (c) => {
  const body = await c.req.json();
  const current = await kvGet(c.env, 'settings', DEFAULT_SETTINGS);
  const updated = { ...current, ...body, updatedAt: new Date().toISOString() };
  await kvPut(c.env, 'settings', updated);
  return c.json({ success: true, settings: updated });
});

app.post('/api/change-password', requireAuth, async (c) => {
  const { current, newPassword } = await c.req.json();
  const envPass = c.env.ADMIN_PASSWORD || 'botpanel123';
  const storedHash = await kvGet(c.env, 'admin:password_hash');

  let ok = storedHash ? storedHash === hashPassword(current) : current === envPass;
  if (!ok) return c.json({ error: 'رمز فعلی اشتباه است' }, 400);
  if (!newPassword || newPassword.length < 6) return c.json({ error: 'رمز جدید باید حداقل ۶ کاراکتر باشد' }, 400);

  await kvPut(c.env, 'admin:password_hash', hashPassword(newPassword));
  return c.json({ success: true, message: 'رمز عبور با موفقیت تغییر کرد' });
});

// ====================== BOT CONNECTION ======================
app.post('/api/bot/connect', requireAuth, async (c) => {
  const { token } = await c.req.json();
  if (!token) return c.json({ error: 'توکن الزامی است' }, 400);

  // Test token
  const me = await fetch(`https://api.telegram.org/bot${token}/getMe`).then(r => r.json());
  if (!me.ok) return c.json({ error: 'توکن نامعتبر است', details: me }, 400);

  // Save token (in real prod use secret, here we store in KV for simplicity of demo)
  await kvPut(c.env, 'bot:token', token);
  // Also update settings
  const settings = await kvGet(c.env, 'settings', DEFAULT_SETTINGS);
  settings.botUsername = me.result.username;
  settings.botName = me.result.first_name;
  await kvPut(c.env, 'settings', settings);

  return c.json({
    success: true,
    bot: {
      id: me.result.id,
      username: me.result.username,
      name: me.result.first_name
    }
  });
});

app.get('/api/bot/info', requireAuth, async (c) => {
  const token = c.env.BOT_TOKEN || await kvGet(c.env, 'bot:token');
  if (!token) return c.json({ connected: false });

  const me = await fetch(`https://api.telegram.org/bot${token}/getMe`).then(r => r.json());
  if (!me.ok) return c.json({ connected: false, error: me });

  return c.json({
    connected: true,
    bot: me.result
  });
});

app.post('/api/bot/set-webhook', requireAuth, async (c) => {
  const token = c.env.BOT_TOKEN || await kvGet(c.env, 'bot:token');
  if (!token) return c.json({ error: 'ابتدا توکن را تنظیم کنید' }, 400);

  const url = new URL(c.req.url);
  const webhookUrl = `${url.protocol}//${url.host}/webhook`;
  const secret = c.env.WEBHOOK_SECRET || 'botpanel-secret';

  const res = await fetch(`https://api.telegram.org/bot${token}/setWebhook`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: webhookUrl,
      secret_token: secret,
      allowed_updates: ['message', 'callback_query', 'my_chat_member']
    })
  }).then(r => r.json());

  return c.json(res);
});

// ====================== MENUS ======================
app.get('/api/menus', requireAuth, async (c) => {
  const menus = await kvGet(c.env, 'menus', DEFAULT_MENUS);
  return c.json(menus);
});

app.post('/api/menus', requireAuth, async (c) => {
  const menus = await c.req.json();
  await kvPut(c.env, 'menus', menus);
  return c.json({ success: true });
});

app.post('/api/menus/:id', requireAuth, async (c) => {
  const id = c.req.param('id');
  const body = await c.req.json();
  let menus = await kvGet(c.env, 'menus', DEFAULT_MENUS);
  const idx = menus.findIndex(m => m.id === id);
  if (idx >= 0) {
    menus[idx] = { ...menus[idx], ...body };
  } else {
    menus.push({ id, ...body });
  }
  await kvPut(c.env, 'menus', menus);
  return c.json({ success: true });
});

// ====================== USERS ======================
app.get('/api/users', requireAuth, async (c) => {
  const users = await kvGet(c.env, 'users', {});
  const list = Object.values(users).sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
  return c.json({ total: list.length, users: list.slice(0, 200) });
});

app.get('/api/users/:id', requireAuth, async (c) => {
  const users = await kvGet(c.env, 'users', {});
  const user = users[c.req.param('id')];
  if (!user) return c.json({ error: 'کاربر یافت نشد' }, 404);
  return c.json(user);
});

app.post('/api/users/:id/ban', requireAuth, async (c) => {
  const users = await kvGet(c.env, 'users', {});
  const id = c.req.param('id');
  if (!users[id]) return c.json({ error: 'کاربر یافت نشد' }, 404);
  users[id].banned = true;
  users[id].bannedAt = Date.now();
  await kvPut(c.env, 'users', users);
  return c.json({ success: true });
});

app.post('/api/users/:id/unban', requireAuth, async (c) => {
  const users = await kvGet(c.env, 'users', {});
  const id = c.req.param('id');
  if (!users[id]) return c.json({ error: 'کاربر یافت نشد' }, 404);
  users[id].banned = false;
  delete users[id].bannedAt;
  await kvPut(c.env, 'users', users);
  return c.json({ success: true });
});

// ====================== PRODUCTS / SHOP ======================
app.get('/api/products', requireAuth, async (c) => {
  const products = await kvGet(c.env, 'products', []);
  return c.json(products);
});

app.post('/api/products', requireAuth, async (c) => {
  const body = await c.req.json();
  const products = await kvGet(c.env, 'products', []);
  const product = {
    id: generateId(),
    name: body.name || 'محصول جدید',
    description: body.description || '',
    price: Number(body.price) || 0,
    stock: Number(body.stock) ?? -1, // -1 = unlimited
    category: body.category || 'عمومی',
    image: body.image || null,
    active: body.active !== false,
    createdAt: Date.now()
  };
  products.push(product);
  await kvPut(c.env, 'products', products);
  return c.json({ success: true, product });
});

app.put('/api/products/:id', requireAuth, async (c) => {
  const id = c.req.param('id');
  const body = await c.req.json();
  let products = await kvGet(c.env, 'products', []);
  const idx = products.findIndex(p => p.id === id);
  if (idx < 0) return c.json({ error: 'محصول یافت نشد' }, 404);
  products[idx] = { ...products[idx], ...body, updatedAt: Date.now() };
  await kvPut(c.env, 'products', products);
  return c.json({ success: true, product: products[idx] });
});

app.delete('/api/products/:id', requireAuth, async (c) => {
  const id = c.req.param('id');
  let products = await kvGet(c.env, 'products', []);
  products = products.filter(p => p.id !== id);
  await kvPut(c.env, 'products', products);
  return c.json({ success: true });
});

// ====================== ORDERS ======================
app.get('/api/orders', requireAuth, async (c) => {
  const orders = await kvGet(c.env, 'orders', []);
  return c.json(orders.sort((a, b) => b.createdAt - a.createdAt).slice(0, 100));
});

app.post('/api/orders/:id/status', requireAuth, async (c) => {
  const id = c.req.param('id');
  const { status } = await c.req.json();
  let orders = await kvGet(c.env, 'orders', []);
  const idx = orders.findIndex(o => o.id === id);
  if (idx < 0) return c.json({ error: 'سفارش یافت نشد' }, 404);
  orders[idx].status = status;
  orders[idx].updatedAt = Date.now();
  await kvPut(c.env, 'orders', orders);
  return c.json({ success: true });
});

// ====================== BROADCAST ======================
app.post('/api/broadcast', requireAuth, async (c) => {
  const { text, parse_mode = 'HTML' } = await c.req.json();
  if (!text) return c.json({ error: 'متن پیام الزامی است' }, 400);

  const users = await kvGet(c.env, 'users', {});
  const userIds = Object.keys(users).filter(id => !users[id].banned);

  // Queue for cron processing (simple version: store queue)
  const queue = await kvGet(c.env, 'broadcast:queue', []);
  queue.push({
    id: generateId(),
    text,
    parse_mode,
    userIds,
    sent: 0,
    failed: 0,
    createdAt: Date.now(),
    status: 'pending'
  });
  await kvPut(c.env, 'broadcast:queue', queue);

  return c.json({
    success: true,
    message: `پیام در صف قرار گرفت. تعداد کاربران: ${userIds.length}`,
    total: userIds.length
  });
});

app.get('/api/broadcast/status', requireAuth, async (c) => {
  const queue = await kvGet(c.env, 'broadcast:queue', []);
  return c.json(queue);
});

// ====================== STATS ======================
app.get('/api/stats', requireAuth, async (c) => {
  const users = await kvGet(c.env, 'users', {});
  const products = await kvGet(c.env, 'products', []);
  const orders = await kvGet(c.env, 'orders', []);
  const userList = Object.values(users);

  const today = new Date().toDateString();
  const todayUsers = userList.filter(u => u.lastSeen && new Date(u.lastSeen).toDateString() === today).length;
  const totalOrders = orders.length;
  const revenue = orders.filter(o => o.status === 'paid' || o.status === 'delivered')
    .reduce((sum, o) => sum + (o.total || 0), 0);

  return c.json({
    totalUsers: userList.length,
    activeToday: todayUsers,
    banned: userList.filter(u => u.banned).length,
    totalProducts: products.length,
    totalOrders,
    revenue,
    lastUpdated: new Date().toISOString()
  });
});

// ====================== TELEGRAM WEBHOOK ======================
app.post('/webhook', async (c) => {
  const secret = c.env.WEBHOOK_SECRET || 'botpanel-secret';
  const headerSecret = c.req.header('X-Telegram-Bot-Api-Secret-Token');
  if (secret && headerSecret !== secret) {
    return c.text('Forbidden', 403);
  }

  const update = await c.req.json();
  const env = c.env;

  try {
    await handleUpdate(env, update);
  } catch (err) {
    console.error('Webhook error:', err);
  }

  return c.text('ok');
});

async function handleUpdate(env, update) {
  const token = env.BOT_TOKEN || await kvGet(env, 'bot:token');
  if (!token) return;

  // Message
  if (update.message) {
    const msg = update.message;
    const chatId = msg.chat.id;
    const userId = String(msg.from.id);
    const text = (msg.text || '').trim();

    // Save / update user
    await upsertUser(env, msg.from);

    const settings = await kvGet(env, 'settings', DEFAULT_SETTINGS);
    if (settings.maintenance) {
      await sendMessage(token, chatId, settings.maintenanceMessage);
      return;
    }

    const users = await kvGet(env, 'users', {});
    if (users[userId]?.banned) {
      await sendMessage(token, chatId, 'شما از استفاده از ربات محروم شده‌اید.');
      return;
    }

    if (text === '/start' || text.startsWith('/start ')) {
      await sendStart(token, chatId, settings, env);
      return;
    }

    if (text === '/help') {
      await sendMessage(token, chatId, settings.helpMessage || 'راهنما');
      return;
    }

    if (text === '/id') {
      await sendMessage(token, chatId, `شناسه شما: <code>${userId}</code>`, 'HTML');
      return;
    }

    // Simple shop entry
    if (text === '🛍 فروشگاه' || text === '/shop') {
      await sendShop(token, chatId, env);
      return;
    }
  }

  // Callback query
  if (update.callback_query) {
    const cq = update.callback_query;
    const chatId = cq.message.chat.id;
    const data = cq.data || '';
    const userId = String(cq.from.id);

    await upsertUser(env, cq.from);
    await answerCallback(token, cq.id);

    if (data === 'shop') {
      await sendShop(token, chatId, env);
    } else if (data === 'help') {
      const settings = await kvGet(env, 'settings', DEFAULT_SETTINGS);
      await sendMessage(token, chatId, settings.helpMessage || 'راهنما');
    } else if (data === 'profile') {
      const users = await kvGet(env, 'users', {});
      const u = users[userId] || {};
      await sendMessage(token, chatId,
        `👤 پروفایل شما\n\nنام: ${u.first_name || '-'} ${u.last_name || ''}\nیوزرنیم: @${u.username || '-'}\nشناسه: <code>${userId}</code>\nتاریخ عضویت: ${u.joinedAt ? new Date(u.joinedAt).toLocaleDateString('fa-IR') : '-'}`,
        'HTML'
      );
    } else if (data === 'support') {
      const settings = await kvGet(env, 'settings', DEFAULT_SETTINGS);
      const support = settings.supportUsername ? `@${settings.supportUsername}` : 'پشتیبانی تعریف نشده';
      await sendMessage(token, chatId, `📞 پشتیبانی: ${support}`);
    } else if (data.startsWith('buy:')) {
      const productId = data.split(':')[1];
      await handleBuy(token, chatId, userId, productId, env);
    }
  }
}

async function upsertUser(env, from) {
  const users = await kvGet(env, 'users', {});
  const id = String(from.id);
  const existing = users[id] || {};
  users[id] = {
    ...existing,
    id,
    first_name: from.first_name,
    last_name: from.last_name || '',
    username: from.username || '',
    language_code: from.language_code || 'fa',
    lastSeen: Date.now(),
    joinedAt: existing.joinedAt || Date.now()
  };
  await kvPut(env, 'users', users);
}

async function sendMessage(token, chatId, text, parse_mode = null) {
  const body = { chat_id: chatId, text };
  if (parse_mode) body.parse_mode = parse_mode;
  return fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
}

async function answerCallback(token, callbackQueryId, text = '') {
  return fetch(`https://api.telegram.org/bot${token}/answerCallbackQuery`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ callback_query_id: callbackQueryId, text })
  });
}

async function sendStart(token, chatId, settings, env) {
  const menus = await kvGet(env, 'menus', DEFAULT_MENUS);
  const main = menus.find(m => m.id === 'main') || DEFAULT_MENUS[0];

  const keyboard = {
    inline_keyboard: main.buttons.map(row =>
      row.map(btn => ({
        text: btn.text,
        callback_data: btn.callback || btn.text
      }))
    )
  };

  await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: chatId,
      text: settings.startMessage || 'سلام!',
      reply_markup: keyboard
    })
  });
}

async function sendShop(token, chatId, env) {
  const products = await kvGet(env, 'products', []);
  const active = products.filter(p => p.active !== false);

  if (active.length === 0) {
    await sendMessage(token, chatId, 'در حال حاضر محصولی موجود نیست.');
    return;
  }

  let text = '🛍 <b>فروشگاه</b>\n\n';
  const buttons = [];

  for (const p of active.slice(0, 10)) {
    text += `• <b>${p.name}</b> — ${p.price.toLocaleString('fa-IR')} تومان\n${p.description ? p.description.slice(0, 60) + '\n' : ''}\n`;
    buttons.push([{ text: `خرید ${p.name}`, callback_data: `buy:${p.id}` }]);
  }

  await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: chatId,
      text,
      parse_mode: 'HTML',
      reply_markup: { inline_keyboard: buttons }
    })
  });
}

async function handleBuy(token, chatId, userId, productId, env) {
  const products = await kvGet(env, 'products', []);
  const product = products.find(p => p.id === productId);
  if (!product) {
    await sendMessage(token, chatId, 'محصول یافت نشد.');
    return;
  }

  // Create order
  const orders = await kvGet(env, 'orders', []);
  const order = {
    id: generateId(),
    userId,
    productId,
    productName: product.name,
    price: product.price,
    total: product.price,
    status: 'pending',
    createdAt: Date.now()
  };
  orders.push(order);
  await kvPut(env, 'orders', orders);

  // Decrease stock if limited
  if (product.stock > 0) {
    product.stock -= 1;
    await kvPut(env, 'products', products);
  }

  await sendMessage(token, chatId,
    `✅ سفارش شما ثبت شد.\n\nمحصول: ${product.name}\nمبلغ: ${product.price.toLocaleString('fa-IR')} تومان\nکد سفارش: <code>${order.id}</code>\n\nبرای پرداخت با پشتیبانی در ارتباط باشید.`,
    'HTML'
  );
}

// ====================== CRON (broadcast queue) ======================
async function processBroadcastQueue(env) {
  const queue = await kvGet(env, 'broadcast:queue', []);
  const pending = queue.find(q => q.status === 'pending');
  if (!pending) return;

  const token = env.BOT_TOKEN || await kvGet(env, 'bot:token');
  if (!token) return;

  const batch = pending.userIds.splice(0, 20); // 20 per run to stay under limits
  for (const uid of batch) {
    try {
      await sendMessage(token, uid, pending.text, pending.parse_mode);
      pending.sent++;
    } catch {
      pending.failed++;
    }
  }

  if (pending.userIds.length === 0) {
    pending.status = 'done';
  }
  await kvPut(env, 'broadcast:queue', queue);
}

// ====================== PANEL HTML ======================
async function getPanelHtml(env) {
  const title = env.PANEL_TITLE || 'BotPanel Pro';
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${title} — پنل مدیریت ربات</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script>
    tailwind.config = {
      darkMode: 'class',
      theme: {
        extend: {
          colors: {
            primary: { 500: '#3b82f6', 600: '#2563eb', 700: '#1d4ed8' },
            surface: { 800: '#1e293b', 900: '#0f172a', 950: '#020617' }
          }
        }
      }
    }
  </script>
  <style>
    @import url('https://fonts.googleapis.com/css2?family=Vazirmatn:wght@300;400;500;600;700&display=swap');
    body { font-family: 'Vazirmatn', system-ui, sans-serif; }
    .glass { background: rgba(30, 41, 59, 0.7); backdrop-filter: blur(12px); }
  </style>
</head>
<body class="bg-surface-950 text-slate-100 min-h-screen">
  <div id="app" class="min-h-screen">
    <!-- Login -->
    <div id="login-view" class="min-h-screen flex items-center justify-center p-4">
      <div class="w-full max-w-md">
        <div class="text-center mb-8">
          <div class="inline-flex items-center justify-center w-16 h-16 rounded-2xl bg-primary-600 mb-4">
            <svg xmlns="http://www.w3.org/2000/svg" class="w-8 h-8" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 19l9 2-9-18-9 18 9-2zm0 0v-8"/></svg>
          </div>
          <h1 class="text-2xl font-bold">${title}</h1>
          <p class="text-slate-400 mt-2">برای مدیریت ربات وارد شوید</p>
        </div>
        <div class="glass rounded-2xl p-6 border border-slate-700/50">
          <label class="block text-sm text-slate-400 mb-2">رمز عبور</label>
          <input id="password" type="password" class="w-full bg-slate-800/80 border border-slate-600 rounded-xl px-4 py-3 focus:outline-none focus:ring-2 focus:ring-primary-500" placeholder="••••••••" />
          <button id="login-btn" class="w-full mt-4 bg-primary-600 hover:bg-primary-700 text-white font-medium py-3 rounded-xl transition">ورود</button>
          <p id="login-error" class="text-red-400 text-sm mt-3 hidden"></p>
        </div>
        <p class="text-center text-slate-500 text-xs mt-6">قدرت‌گرفته از Cloudflare Workers</p>
      </div>
    </div>

    <!-- Dashboard -->
    <div id="dashboard-view" class="hidden">
      <header class="border-b border-slate-800 bg-surface-900/80 sticky top-0 z-50">
        <div class="max-w-7xl mx-auto px-4 py-3 flex items-center justify-between">
          <div class="flex items-center gap-3">
            <div class="w-9 h-9 rounded-xl bg-primary-600 flex items-center justify-center">
              <svg xmlns="http://www.w3.org/2000/svg" class="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 19l9 2-9-18-9 18 9-2zm0 0v-8"/></svg>
            </div>
            <span class="font-bold text-lg">${title}</span>
          </div>
          <div class="flex items-center gap-3">
            <span id="bot-status" class="text-xs px-2 py-1 rounded-full bg-slate-800 text-slate-400">در حال بررسی...</span>
            <button id="logout-btn" class="text-sm text-slate-400 hover:text-white">خروج</button>
          </div>
        </div>
      </header>

      <div class="max-w-7xl mx-auto px-4 py-6 flex gap-6">
        <!-- Sidebar -->
        <aside class="w-56 flex-shrink-0 hidden md:block">
          <nav class="space-y-1">
            <button data-tab="overview" class="tab-btn active w-full text-right px-4 py-2.5 rounded-xl hover:bg-slate-800 transition">📊 داشبورد</button>
            <button data-tab="settings" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl hover:bg-slate-800 transition">⚙️ تنظیمات</button>
            <button data-tab="menus" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl hover:bg-slate-800 transition">🎛 منوها</button>
            <button data-tab="products" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl hover:bg-slate-800 transition">🛍 محصولات</button>
            <button data-tab="orders" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl hover:bg-slate-800 transition">📦 سفارش‌ها</button>
            <button data-tab="users" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl hover:bg-slate-800 transition">👥 کاربران</button>
            <button data-tab="broadcast" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl hover:bg-slate-800 transition">📢 ارسال همگانی</button>
            <button data-tab="bot" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl hover:bg-slate-800 transition">🤖 اتصال ربات</button>
          </nav>
        </aside>

        <!-- Content -->
        <main class="flex-1 min-w-0">
          <!-- Overview -->
          <section id="tab-overview" class="tab-content">
            <h2 class="text-xl font-bold mb-4">داشبورد</h2>
            <div class="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
              <div class="glass rounded-2xl p-4 border border-slate-700/50">
                <p class="text-slate-400 text-sm">کل کاربران</p>
                <p id="stat-users" class="text-2xl font-bold mt-1">-</p>
              </div>
              <div class="glass rounded-2xl p-4 border border-slate-700/50">
                <p class="text-slate-400 text-sm">فعال امروز</p>
                <p id="stat-today" class="text-2xl font-bold mt-1">-</p>
              </div>
              <div class="glass rounded-2xl p-4 border border-slate-700/50">
                <p class="text-slate-400 text-sm">سفارش‌ها</p>
                <p id="stat-orders" class="text-2xl font-bold mt-1">-</p>
              </div>
              <div class="glass rounded-2xl p-4 border border-slate-700/50">
                <p class="text-slate-400 text-sm">درآمد</p>
                <p id="stat-revenue" class="text-2xl font-bold mt-1">-</p>
              </div>
            </div>
            <div class="glass rounded-2xl p-5 border border-slate-700/50">
              <h3 class="font-semibold mb-2">راهنمای سریع</h3>
              <ul class="text-sm text-slate-300 space-y-1 list-disc list-inside">
                <li>از بخش «اتصال ربات» توکن را وارد و وب‌هوک را تنظیم کنید.</li>
                <li>منوها و پیام شروع را در بخش تنظیمات و منوها ویرایش کنید.</li>
                <li>محصولات را اضافه کنید تا فروشگاه فعال شود.</li>
                <li>ارسال همگانی از طریق صف پردازش می‌شود (هر ۵ دقیقه).</li>
              </ul>
            </div>
          </section>

          <!-- Settings -->
          <section id="tab-settings" class="tab-content hidden">
            <h2 class="text-xl font-bold mb-4">تنظیمات عمومی</h2>
            <div class="glass rounded-2xl p-5 border border-slate-700/50 space-y-4">
              <div>
                <label class="text-sm text-slate-400">نام ربات</label>
                <input id="set-botName" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5" />
              </div>
              <div>
                <label class="text-sm text-slate-400">پیام شروع (/start)</label>
                <textarea id="set-startMessage" rows="4" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5"></textarea>
              </div>
              <div>
                <label class="text-sm text-slate-400">پیام راهنما</label>
                <textarea id="set-helpMessage" rows="3" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5"></textarea>
              </div>
              <div>
                <label class="text-sm text-slate-400">یوزرنیم پشتیبانی (بدون @)</label>
                <input id="set-supportUsername" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5" />
              </div>
              <div class="flex items-center gap-2">
                <input type="checkbox" id="set-maintenance" class="rounded" />
                <label for="set-maintenance">حالت تعمیر و نگهداری</label>
              </div>
              <button id="save-settings" class="bg-primary-600 hover:bg-primary-700 px-6 py-2.5 rounded-xl font-medium">ذخیره تنظیمات</button>
            </div>
          </section>

          <!-- Menus -->
          <section id="tab-menus" class="tab-content hidden">
            <h2 class="text-xl font-bold mb-4">مدیریت منوها</h2>
            <div class="glass rounded-2xl p-5 border border-slate-700/50">
              <p class="text-sm text-slate-400 mb-3">منوی اصلی به صورت اینلاین نمایش داده می‌شود. ساختار را به صورت JSON ویرایش کنید.</p>
              <textarea id="menus-json" rows="14" class="w-full bg-slate-800 border border-slate-600 rounded-xl px-4 py-3 font-mono text-sm" dir="ltr"></textarea>
              <button id="save-menus" class="mt-3 bg-primary-600 hover:bg-primary-700 px-6 py-2.5 rounded-xl font-medium">ذخیره منوها</button>
            </div>
          </section>

          <!-- Products -->
          <section id="tab-products" class="tab-content hidden">
            <div class="flex items-center justify-between mb-4">
              <h2 class="text-xl font-bold">محصولات</h2>
              <button id="add-product-btn" class="bg-primary-600 hover:bg-primary-700 px-4 py-2 rounded-xl text-sm">+ محصول جدید</button>
            </div>
            <div id="products-list" class="space-y-3"></div>
          </section>

          <!-- Orders -->
          <section id="tab-orders" class="tab-content hidden">
            <h2 class="text-xl font-bold mb-4">سفارش‌ها</h2>
            <div id="orders-list" class="space-y-3"></div>
          </section>

          <!-- Users -->
          <section id="tab-users" class="tab-content hidden">
            <h2 class="text-xl font-bold mb-4">کاربران</h2>
            <div id="users-list" class="space-y-2"></div>
          </section>

          <!-- Broadcast -->
          <section id="tab-broadcast" class="tab-content hidden">
            <h2 class="text-xl font-bold mb-4">ارسال همگانی</h2>
            <div class="glass rounded-2xl p-5 border border-slate-700/50 space-y-4">
              <textarea id="broadcast-text" rows="5" class="w-full bg-slate-800 border border-slate-600 rounded-xl px-4 py-3" placeholder="متن پیام (HTML پشتیبانی می‌شود)"></textarea>
              <button id="send-broadcast" class="bg-primary-600 hover:bg-primary-700 px-6 py-2.5 rounded-xl font-medium">ارسال به همه کاربران</button>
              <div id="broadcast-status" class="text-sm text-slate-400"></div>
            </div>
          </section>

          <!-- Bot Connect -->
          <section id="tab-bot" class="tab-content hidden">
            <h2 class="text-xl font-bold mb-4">اتصال ربات</h2>
            <div class="glass rounded-2xl p-5 border border-slate-700/50 space-y-4">
              <div>
                <label class="text-sm text-slate-400">توکن ربات (از @BotFather)</label>
                <input id="bot-token" type="password" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5" dir="ltr" placeholder="123456:ABC-DEF..." />
              </div>
              <div class="flex gap-3">
                <button id="connect-bot" class="bg-primary-600 hover:bg-primary-700 px-5 py-2.5 rounded-xl">تست و ذخیره توکن</button>
                <button id="set-webhook" class="bg-slate-700 hover:bg-slate-600 px-5 py-2.5 rounded-xl">تنظیم وب‌هوک</button>
              </div>
              <div id="bot-info" class="text-sm text-slate-300"></div>
            </div>
            <div class="mt-6 glass rounded-2xl p-5 border border-slate-700/50">
              <h3 class="font-semibold mb-2">تغییر رمز پنل</h3>
              <input id="new-password" type="password" class="w-full bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5 mb-2" placeholder="رمز جدید" />
              <input id="current-password" type="password" class="w-full bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5 mb-3" placeholder="رمز فعلی" />
              <button id="change-pass" class="bg-slate-700 hover:bg-slate-600 px-5 py-2.5 rounded-xl text-sm">تغییر رمز</button>
            </div>
          </section>
        </main>
      </div>
    </div>
  </div>

  <script>
    const $ = (s) => document.querySelector(s);
    const $$ = (s) => document.querySelectorAll(s);
    let token = localStorage.getItem('bp_token') || '';

    async function api(path, opts = {}) {
      const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
      if (token) headers['X-Panel-Token'] = token;
      const res = await fetch('/api' + path, { ...opts, headers });
      const data = await res.json().catch(() => ({}));
      if (res.status === 401) {
        localStorage.removeItem('bp_token');
        location.reload();
      }
      return { ok: res.ok, status: res.status, data };
    }

    // Login
    $('#login-btn').onclick = async () => {
      const password = $('#password').value;
      const { ok, data } = await api('/login', { method: 'POST', body: JSON.stringify({ password }) });
      if (ok) {
        token = data.token;
        localStorage.setItem('bp_token', token);
        showDashboard();
      } else {
        $('#login-error').textContent = data.error || 'خطا در ورود';
        $('#login-error').classList.remove('hidden');
      }
    };
    $('#password').addEventListener('keydown', e => { if (e.key === 'Enter') $('#login-btn').click(); });

    function showDashboard() {
      $('#login-view').classList.add('hidden');
      $('#dashboard-view').classList.remove('hidden');
      loadOverview();
      checkBot();
    }

    // Tabs
    $$('.tab-btn').forEach(btn => {
      btn.onclick = () => {
        $$('.tab-btn').forEach(b => b.classList.remove('active', 'bg-slate-800'));
        btn.classList.add('active', 'bg-slate-800');
        $$('.tab-content').forEach(t => t.classList.add('hidden'));
        $('#tab-' + btn.dataset.tab).classList.remove('hidden');
        if (btn.dataset.tab === 'overview') loadOverview();
        if (btn.dataset.tab === 'settings') loadSettings();
        if (btn.dataset.tab === 'menus') loadMenus();
        if (btn.dataset.tab === 'products') loadProducts();
        if (btn.dataset.tab === 'orders') loadOrders();
        if (btn.dataset.tab === 'users') loadUsers();
        if (btn.dataset.tab === 'bot') checkBot();
      };
    });

    $('#logout-btn').onclick = async () => {
      await api('/logout', { method: 'POST' });
      localStorage.removeItem('bp_token');
      location.reload();
    };

    async function loadOverview() {
      const { data } = await api('/stats');
      $('#stat-users').textContent = data.totalUsers ?? '-';
      $('#stat-today').textContent = data.activeToday ?? '-';
      $('#stat-orders').textContent = data.totalOrders ?? '-';
      $('#stat-revenue').textContent = (data.revenue ?? 0).toLocaleString('fa-IR');
    }

    async function loadSettings() {
      const { data } = await api('/settings');
      $('#set-botName').value = data.botName || '';
      $('#set-startMessage').value = data.startMessage || '';
      $('#set-helpMessage').value = data.helpMessage || '';
      $('#set-supportUsername').value = data.supportUsername || '';
      $('#set-maintenance').checked = !!data.maintenance;
    }

    $('#save-settings').onclick = async () => {
      await api('/settings', {
        method: 'POST',
        body: JSON.stringify({
          botName: $('#set-botName').value,
          startMessage: $('#set-startMessage').value,
          helpMessage: $('#set-helpMessage').value,
          supportUsername: $('#set-supportUsername').value,
          maintenance: $('#set-maintenance').checked
        })
      });
      alert('تنظیمات ذخیره شد');
    };

    async function loadMenus() {
      const { data } = await api('/menus');
      $('#menus-json').value = JSON.stringify(data, null, 2);
    }
    $('#save-menus').onclick = async () => {
      try {
        const menus = JSON.parse($('#menus-json').value);
        await api('/menus', { method: 'POST', body: JSON.stringify(menus) });
        alert('منوها ذخیره شد');
      } catch (e) {
        alert('JSON نامعتبر است');
      }
    };

    async function loadProducts() {
      const { data } = await api('/products');
      const el = $('#products-list');
      if (!data.length) {
        el.innerHTML = '<p class="text-slate-400">محصولی وجود ندارد.</p>';
        return;
      }
      el.innerHTML = data.map(p => \`
        <div class="glass rounded-xl p-4 border border-slate-700/50 flex justify-between items-center">
          <div>
            <p class="font-medium">\${p.name}</p>
            <p class="text-sm text-slate-400">\${p.price.toLocaleString('fa-IR')} تومان • موجودی: \${p.stock < 0 ? 'نامحدود' : p.stock}</p>
          </div>
          <button onclick="deleteProduct('\${p.id}')" class="text-red-400 text-sm hover:underline">حذف</button>
        </div>
      \`).join('');
    }

    window.deleteProduct = async (id) => {
      if (!confirm('حذف شود؟')) return;
      await api('/products/' + id, { method: 'DELETE' });
      loadProducts();
    };

    $('#add-product-btn').onclick = async () => {
      const name = prompt('نام محصول:');
      if (!name) return;
      const price = Number(prompt('قیمت (تومان):', '0')) || 0;
      await api('/products', { method: 'POST', body: JSON.stringify({ name, price, stock: -1 }) });
      loadProducts();
    };

    async function loadOrders() {
      const { data } = await api('/orders');
      const el = $('#orders-list');
      if (!data.length) {
        el.innerHTML = '<p class="text-slate-400">سفارشی ثبت نشده.</p>';
        return;
      }
      el.innerHTML = data.map(o => \`
        <div class="glass rounded-xl p-4 border border-slate-700/50">
          <div class="flex justify-between">
            <span class="font-medium">\${o.productName}</span>
            <span class="text-sm \${o.status === 'pending' ? 'text-yellow-400' : 'text-green-400'}">\${o.status}</span>
          </div>
          <p class="text-sm text-slate-400 mt-1">\${o.total?.toLocaleString('fa-IR')} تومان • کاربر: \${o.userId} • \${new Date(o.createdAt).toLocaleString('fa-IR')}</p>
        </div>
      \`).join('');
    }

    async function loadUsers() {
      const { data } = await api('/users');
      const el = $('#users-list');
      el.innerHTML = (data.users || []).map(u => \`
        <div class="glass rounded-xl px-4 py-3 border border-slate-700/50 flex justify-between items-center">
          <div>
            <span class="font-medium">\${u.first_name || ''} \${u.last_name || ''}</span>
            <span class="text-slate-400 text-sm"> @\${u.username || '-'} • \${u.id}</span>
            \${u.banned ? '<span class="text-red-400 text-xs mr-2">محروم</span>' : ''}
          </div>
          <button onclick="toggleBan('\${u.id}', \${!!u.banned})" class="text-xs px-3 py-1 rounded-lg \${u.banned ? 'bg-green-900/50 text-green-400' : 'bg-red-900/50 text-red-400'}">
            \${u.banned ? 'رفع محرومیت' : 'محروم کردن'}
          </button>
        </div>
      \`).join('') || '<p class="text-slate-400">کاربری یافت نشد.</p>';
    }

    window.toggleBan = async (id, isBanned) => {
      await api('/users/' + id + (isBanned ? '/unban' : '/ban'), { method: 'POST' });
      loadUsers();
    };

    $('#send-broadcast').onclick = async () => {
      const text = $('#broadcast-text').value.trim();
      if (!text) return alert('متن را وارد کنید');
      const { data } = await api('/broadcast', { method: 'POST', body: JSON.stringify({ text }) });
      $('#broadcast-status').textContent = data.message || 'ارسال شد';
    };

    async function checkBot() {
      const { data } = await api('/bot/info');
      const el = $('#bot-status');
      if (data.connected) {
        el.textContent = '@' + data.bot.username;
        el.className = 'text-xs px-2 py-1 rounded-full bg-green-900/50 text-green-400';
        $('#bot-info').innerHTML = \`ربات متصل: <b>@\${data.bot.username}</b> (\${data.bot.first_name})\`;
      } else {
        el.textContent = 'متصل نیست';
        el.className = 'text-xs px-2 py-1 rounded-full bg-red-900/50 text-red-400';
      }
    }

    $('#connect-bot').onclick = async () => {
      const t = $('#bot-token').value.trim();
      if (!t) return alert('توکن را وارد کنید');
      const { ok, data } = await api('/bot/connect', { method: 'POST', body: JSON.stringify({ token: t }) });
      if (ok) {
        alert('ربات متصل شد: @' + data.bot.username);
        checkBot();
      } else {
        alert(data.error || 'خطا');
      }
    };

    $('#set-webhook').onclick = async () => {
      const { data } = await api('/bot/set-webhook', { method: 'POST' });
      alert(data.ok ? 'وب‌هوک با موفقیت تنظیم شد' : (data.description || 'خطا در تنظیم وب‌هوک'));
    };

    $('#change-pass').onclick = async () => {
      const { ok, data } = await api('/change-password', {
        method: 'POST',
        body: JSON.stringify({
          current: $('#current-password').value,
          newPassword: $('#new-password').value
        })
      });
      alert(ok ? data.message : (data.error || 'خطا'));
    };

    // Init
    if (token) {
      api('/me').then(({ ok }) => {
        if (ok) showDashboard();
        else localStorage.removeItem('bp_token');
      });
    }
  </script>
</body>
</html>`;
}

function getMiniAppHtml() {
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>پرتال مشتری</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script src="https://telegram.org/js/telegram-web-app.js"></script>
  <style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;}</style>
</head>
<body class="p-4">
  <h1 class="text-xl font-bold mb-4">🛍 فروشگاه</h1>
  <p class="text-slate-400">مینی‌اپ مشتری — این بخش را می‌توانید گسترش دهید.</p>
  <script>
    if (window.Telegram?.WebApp) {
      Telegram.WebApp.ready();
      Telegram.WebApp.expand();
    }
  </script>
</body>
</html>`;
}

// ====================== EXPORT ======================
export default {
  async fetch(request, env, ctx) {
    return app.fetch(request, env, ctx);
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(processBroadcastQueue(env));
  }
};
