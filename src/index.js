/**
 * ╔══════════════════════════════════════════════════════════════╗
 * ║  BotPanel Pro v2.5 - Config Sales — Advanced Telegram Bot Admin Panel      ║
 * ║  Single-file • Cloudflare Workers + KV • RTL Persian/EN     ║
 * ║  Features: Shop, Wallet, Discounts, Force-Join, Admin cmds, ║
 * ║  Broadcast queue, Stats, Mini-App, Backup, Menus, Orders...  ║
 * ╚══════════════════════════════════════════════════════════════╝
 */

import { Hono } from 'hono';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';
import {
  hashPassword,
  verifyPassword,
  createSession,
  readSession,
  revokeSession,
  SECURITY_DEFAULTS
} from './security.js';

const app = new Hono();
const VERSION = '2.5.0';

// ─────────────────────── Helpers ───────────────────────
async function kvGet(env, key, fallback = null) {
  try {
    const v = await env.BOT_KV.get(key, 'json');
    return v ?? fallback;
  } catch { return fallback; }
}
async function kvPut(env, key, value, ttl = null) {
  const opts = ttl ? { expirationTtl: ttl } : {};
  await env.BOT_KV.put(key, JSON.stringify(value), opts);
}
async function kvDelete(env, key) { await env.BOT_KV.delete(key); }

function uid() {
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 9);
}
function legacyPasswordHash(pw) {
  let h = 5381;
  for (let i = 0; i < pw.length; i++) h = ((h << 5) + h) ^ pw.charCodeAt(i);
  return 'bp' + (h >>> 0).toString(16);
}
function now() { return Date.now(); }
function faNum(n) { return Number(n || 0).toLocaleString('fa-IR'); }

async function getToken(env) {
  return env.BOT_TOKEN || (await kvGet(env, 'bot:token')) || null;
}

async function tgApi(token, method, body = {}) {
  const res = await fetch(`https://api.telegram.org/bot${token}/${method}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  return res.json();
}

async function isAuth(c) {
  const token = getCookie(c, SECURITY_DEFAULTS.cookieName);
  if (!token) return false;
  const session = await readSession(c.env, token);
  if (!session) return false;
  c.set('panelSession', session);
  return true;
}
async function requireAuth(c, next) {
  if (!(await isAuth(c))) {
    return c.json({ error: 'Unauthorized', message: 'لطفاً وارد شوید' }, 401);
  }
  const session = c.get('panelSession');
  const path = new URL(c.req.url).pathname;
  if (session?.mustChangePassword && !['/api/me', '/api/change-password'].includes(path)) {
    return c.json({
      error: 'Password change required',
      code: 'PASSWORD_CHANGE_REQUIRED',
      message: 'برای ادامه، ابتدا رمز عبور را به یک رمز حداقل ۱۲ کاراکتری تغییر دهید.'
    }, 403);
  }
  await next();
}

function isAdmin(env, userId) {
  const ids = (env.ADMIN_IDS || '').split(',').map(s => s.trim()).filter(Boolean);
  return ids.includes(String(userId));
}

// ─────────────────────── Defaults ───────────────────────
const DEFAULT_SETTINGS = {
  botName: 'فروشگاه کانفیگ',
  botUsername: '',
  startMessage: 'سلام! به فروشگاه کانفیگ خوش آمدید 👋\nاز منوی زیر سرویس بخرید یا اشتراک‌هایتان را مدیریت کنید.',
  helpMessage: '📖 راهنما\n/start شروع\n/shop خرید سرویس\n/mysubs اشتراک‌های من\n/wallet کیف پول\n/ticket پشتیبانی\n/ref دعوت دوستان\n/id شناسه',
  lang: 'fa',
  forceJoin: false,
  forceJoinChannels: [],
  maintenance: false,
  maintenanceMessage: '🛠 ربات در حال بروزرسانی است.',
  currency: 'تومان',
  supportUsername: '',
  welcomeBonus: 0,
  orderNotifyAdmin: true,
  referralPercent: 10,
  ticketEnabled: true,
  updatedAt: null
};

const DEFAULT_MENUS = [{
  id: 'main',
  name: 'منوی اصلی',
  type: 'inline',              // inline | reply
  buttons: [
    [{ text: '🛍 فروشگاه', callback: 'shop' }, { text: '👤 پروفایل', callback: 'profile' }],
    [{ text: '💰 کیف پول', callback: 'wallet' }, { text: '🎁 کد تخفیف', callback: 'discount' }],
    [{ text: 'ℹ️ راهنما', callback: 'help' }, { text: '📞 پشتیبانی', callback: 'support' }]
  ]
}];

// ─────────────────────── Middleware ───────────────────────
// Mutating API requests must originate from this exact Worker origin.
app.use('/api/*', async (c, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(c.req.method)) {
    const origin = c.req.header('Origin');
    const expectedOrigin = new URL(c.req.url).origin;
    if (!origin || origin !== expectedOrigin) {
      return c.json({ error: 'Forbidden', message: 'درخواست مبدأ معتبر ندارد.' }, 403);
    }
  }
  await next();
});

// ─────────────────────── Static / Panel ───────────────────────
app.get('/', (c) => c.html(panelHtml(c.env)));
app.get('/panel', (c) => c.html(panelHtml(c.env)));
app.get('/portal', (c) => c.html(miniAppHtml()));

// ─────────────────────── Auth ───────────────────────
app.post('/api/login', async (c) => {
  const { password = '' } = await c.req.json().catch(() => ({}));
  if (typeof password !== 'string' || !password) {
    return c.json({ error: 'رمز عبور الزامی است' }, 400);
  }

  let stored;
  try {
    stored = await c.env.BOT_KV.get('admin:password_hash', 'json');
  } catch {
    return c.json({ error: 'ذخیره‌ساز در دسترس نیست؛ ورود انجام نشد.' }, 503);
  }

  let ok = false;
  let mustChangePassword = false;

  if (typeof stored === 'string' && stored.startsWith('pbkdf2-sha256$')) {
    ok = await verifyPassword(password, stored);
  } else if (typeof stored === 'string' && stored.startsWith('bp')) {
    // One-time compatibility path for the legacy, non-cryptographic hash.
    ok = stored === legacyPasswordHash(password);
    if (ok && password.length >= 12) {
      await kvPut(c.env, 'admin:password_hash', await hashPassword(password));
    } else if (ok) {
      mustChangePassword = true;
    }
  } else if (stored == null) {
    const envPass = c.env.ADMIN_PASSWORD;
    if (!envPass) {
      return c.json({
        error: 'ADMIN_PASSWORD تنظیم نشده است.',
        code: 'ADMIN_PASSWORD_NOT_CONFIGURED'
      }, 503);
    }
    if (envPass.length < 12) {
      return c.json({
        error: 'رمز مدیر باید حداقل ۱۲ کاراکتر باشد. Secret را اصلاح کنید.',
        code: 'ADMIN_PASSWORD_TOO_WEAK'
      }, 503);
    }
    ok = password === envPass;
    if (ok) await kvPut(c.env, 'admin:password_hash', await hashPassword(password));
  }

  if (!ok) return c.json({ error: 'رمز عبور اشتباه است' }, 401);

  const session = await createSession(c.env, {
    userAgent: c.req.header('User-Agent') || '',
    mustChangePassword
  });
  setCookie(c, SECURITY_DEFAULTS.cookieName, session.token, {
    ...SECURITY_DEFAULTS.cookieOptions,
    maxAge: session.expiresIn
  });
  return c.json({ success: true, version: VERSION, mustChangePassword });
});

app.post('/api/logout', async (c) => {
  const token = getCookie(c, SECURITY_DEFAULTS.cookieName);
  if (token) await revokeSession(c.env, token);
  deleteCookie(c, SECURITY_DEFAULTS.cookieName, {
    ...SECURITY_DEFAULTS.cookieOptions,
    maxAge: 0
  });
  return c.json({ success: true });
});

app.get('/api/me', requireAuth, (c) => c.json({
  authenticated: true,
  version: VERSION,
  mustChangePassword: !!c.get('panelSession')?.mustChangePassword
}));

// ─────────────────────── Settings ───────────────────────
app.get('/api/settings', requireAuth, async (c) => {
  return c.json(await kvGet(c.env, 'settings', DEFAULT_SETTINGS));
});

app.post('/api/settings', requireAuth, async (c) => {
  const body = await c.req.json();
  const cur = await kvGet(c.env, 'settings', DEFAULT_SETTINGS);
  const next = { ...cur, ...body, updatedAt: new Date().toISOString() };
  await kvPut(c.env, 'settings', next);
  return c.json({ success: true, settings: next });
});

app.post('/api/change-password', requireAuth, async (c) => {
  const { current, newPassword } = await c.req.json().catch(() => ({}));
  if (typeof newPassword !== 'string' || newPassword.length < 12) {
    return c.json({ error: 'رمز جدید باید حداقل ۱۲ کاراکتر باشد.' }, 400);
  }

  let stored;
  try {
    stored = await c.env.BOT_KV.get('admin:password_hash', 'json');
  } catch {
    return c.json({ error: 'ذخیره‌ساز در دسترس نیست؛ رمز تغییر نکرد.' }, 503);
  }

  let ok = false;
  if (typeof stored === 'string' && stored.startsWith('pbkdf2-sha256$')) {
    ok = await verifyPassword(current, stored);
  } else if (typeof stored === 'string' && stored.startsWith('bp')) {
    ok = stored === legacyPasswordHash(current);
  } else if (stored == null && typeof c.env.ADMIN_PASSWORD === 'string') {
    ok = current === c.env.ADMIN_PASSWORD;
  }
  if (!ok) return c.json({ error: 'رمز فعلی اشتباه است' }, 400);

  await kvPut(c.env, 'admin:password_hash', await hashPassword(newPassword));
  const oldToken = getCookie(c, SECURITY_DEFAULTS.cookieName);
  if (oldToken) await revokeSession(c.env, oldToken);
  const session = await createSession(c.env, {
    userAgent: c.req.header('User-Agent') || '',
    mustChangePassword: false
  });
  setCookie(c, SECURITY_DEFAULTS.cookieName, session.token, {
    ...SECURITY_DEFAULTS.cookieOptions,
    maxAge: session.expiresIn
  });
  return c.json({ success: true, message: 'رمز با موفقیت تغییر کرد' });
});

// ─────────────────────── Bot Connect ───────────────────────
app.get('/api/bot/info', requireAuth, async (c) => {
  const token = await getToken(c.env);
  if (!token) return c.json({ connected: false });
  const me = await tgApi(token, 'getMe');
  if (!me.ok) return c.json({ connected: false, error: me });
  const wh = await tgApi(token, 'getWebhookInfo');
  return c.json({ connected: true, bot: me.result, webhook: wh.result });
});

app.post('/api/bot/connect', requireAuth, async (c) => {
  const { token } = await c.req.json();
  if (!token) return c.json({ error: 'توکن الزامی است' }, 400);
  const me = await tgApi(token, 'getMe');
  if (!me.ok) return c.json({ error: 'توکن نامعتبر', details: me }, 400);
  await kvPut(c.env, 'bot:token', token);
  const s = await kvGet(c.env, 'settings', DEFAULT_SETTINGS);
  s.botUsername = me.result.username;
  s.botName = me.result.first_name;
  await kvPut(c.env, 'settings', s);
  return c.json({ success: true, bot: me.result });
});

app.post('/api/bot/set-webhook', requireAuth, async (c) => {
  const token = await getToken(c.env);
  if (!token) return c.json({ error: 'ابتدا توکن را تنظیم کنید' }, 400);
  const url = new URL(c.req.url);
  const webhookUrl = `${url.protocol}//${url.host}/webhook`;
  const secret = c.env.WEBHOOK_SECRET || 'botpanel-secret';
  const res = await tgApi(token, 'setWebhook', {
    url: webhookUrl,
    secret_token: secret,
    allowed_updates: ['message', 'callback_query', 'my_chat_member'],
    drop_pending_updates: true
  });
  return c.json(res);
});

app.post('/api/bot/delete-webhook', requireAuth, async (c) => {
  const token = await getToken(c.env);
  if (!token) return c.json({ error: 'توکن نیست' }, 400);
  return c.json(await tgApi(token, 'deleteWebhook', { drop_pending_updates: true }));
});

// ─────────────────────── Menus ───────────────────────
app.get('/api/menus', requireAuth, async (c) => c.json(await kvGet(c.env, 'menus', DEFAULT_MENUS)));
app.post('/api/menus', requireAuth, async (c) => {
  const menus = await c.req.json();
  await kvPut(c.env, 'menus', menus);
  return c.json({ success: true });
});

// ─────────────────────── Users ───────────────────────
app.get('/api/users', requireAuth, async (c) => {
  const users = await kvGet(c.env, 'users', {});
  const list = Object.values(users).sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
  return c.json({ total: list.length, users: list.slice(0, 300) });
});

app.get('/api/users/:id', requireAuth, async (c) => {
  const users = await kvGet(c.env, 'users', {});
  const u = users[c.req.param('id')];
  if (!u) return c.json({ error: 'یافت نشد' }, 404);
  return c.json(u);
});

app.post('/api/users/:id/ban', requireAuth, async (c) => {
  const users = await kvGet(c.env, 'users', {});
  const id = c.req.param('id');
  if (!users[id]) return c.json({ error: 'یافت نشد' }, 404);
  users[id].banned = true; users[id].bannedAt = now();
  await kvPut(c.env, 'users', users);
  return c.json({ success: true });
});

app.post('/api/users/:id/unban', requireAuth, async (c) => {
  const users = await kvGet(c.env, 'users', {});
  const id = c.req.param('id');
  if (!users[id]) return c.json({ error: 'یافت نشد' }, 404);
  users[id].banned = false; delete users[id].bannedAt;
  await kvPut(c.env, 'users', users);
  return c.json({ success: true });
});

app.post('/api/users/:id/balance', requireAuth, async (c) => {
  const { amount, note } = await c.req.json();
  const users = await kvGet(c.env, 'users', {});
  const id = c.req.param('id');
  if (!users[id]) return c.json({ error: 'یافت نشد' }, 404);
  users[id].balance = (users[id].balance || 0) + Number(amount || 0);
  users[id].balanceLog = users[id].balanceLog || [];
  users[id].balanceLog.push({ amount: Number(amount), note: note || '', at: now() });
  await kvPut(c.env, 'users', users);
  return c.json({ success: true, balance: users[id].balance });
});

app.get('/api/users/export', requireAuth, async (c) => {
  const users = await kvGet(c.env, 'users', {});
  return c.json({ exportedAt: new Date().toISOString(), count: Object.keys(users).length, users });
});

// ─────────────────────── Products ───────────────────────
app.get('/api/products', requireAuth, async (c) => c.json(await kvGet(c.env, 'products', [])));

app.post('/api/products', requireAuth, async (c) => {
  const body = await c.req.json();
  const products = await kvGet(c.env, 'products', []);
  const p = {
    id: uid(),
    name: body.name || 'محصول جدید',
    description: body.description || '',
    price: Number(body.price) || 0,
    stock: body.stock === undefined ? -1 : Number(body.stock),
    category: body.category || 'عمومی',
    image: body.image || null,
    active: body.active !== false,
    digital: !!body.digital,          // فایل/کد تحویل خودکار
    deliveryText: body.deliveryText || '',
    createdAt: now()
  };
  products.push(p);
  await kvPut(c.env, 'products', products);
  return c.json({ success: true, product: p });
});

app.put('/api/products/:id', requireAuth, async (c) => {
  const id = c.req.param('id');
  const body = await c.req.json();
  let products = await kvGet(c.env, 'products', []);
  const i = products.findIndex(p => p.id === id);
  if (i < 0) return c.json({ error: 'یافت نشد' }, 404);
  products[i] = { ...products[i], ...body, updatedAt: now() };
  await kvPut(c.env, 'products', products);
  return c.json({ success: true, product: products[i] });
});

app.delete('/api/products/:id', requireAuth, async (c) => {
  let products = await kvGet(c.env, 'products', []);
  products = products.filter(p => p.id !== c.req.param('id'));
  await kvPut(c.env, 'products', products);
  return c.json({ success: true });
});

// ─────────────────────── Discount Codes ───────────────────────
app.get('/api/discounts', requireAuth, async (c) => c.json(await kvGet(c.env, 'discounts', [])));

app.post('/api/discounts', requireAuth, async (c) => {
  const body = await c.req.json();
  const list = await kvGet(c.env, 'discounts', []);
  const d = {
    id: uid(),
    code: (body.code || '').toUpperCase().trim(),
    type: body.type || 'percent',     // percent | fixed
    value: Number(body.value) || 0,
    maxUses: Number(body.maxUses) || 0,
    used: 0,
    minOrder: Number(body.minOrder) || 0,
    expiresAt: body.expiresAt || null,
    active: true,
    createdAt: now()
  };
  if (!d.code) return c.json({ error: 'کد الزامی است' }, 400);
  list.push(d);
  await kvPut(c.env, 'discounts', list);
  return c.json({ success: true, discount: d });
});

app.delete('/api/discounts/:id', requireAuth, async (c) => {
  let list = await kvGet(c.env, 'discounts', []);
  list = list.filter(d => d.id !== c.req.param('id'));
  await kvPut(c.env, 'discounts', list);
  return c.json({ success: true });
});

// ─────────────────────── Orders ───────────────────────
app.get('/api/orders', requireAuth, async (c) => {
  const orders = await kvGet(c.env, 'orders', []);
  return c.json(orders.sort((a, b) => b.createdAt - a.createdAt).slice(0, 150));
});

app.post('/api/orders/:id/status', requireAuth, async (c) => {
  const id = c.req.param('id');
  const { status, notify } = await c.req.json();
  let orders = await kvGet(c.env, 'orders', []);
  const i = orders.findIndex(o => o.id === id);
  if (i < 0) return c.json({ error: 'یافت نشد' }, 404);
  orders[i].status = status;
  orders[i].updatedAt = now();
  await kvPut(c.env, 'orders', orders);

  if (notify !== false) {
    const token = await getToken(c.env);
    if (token) {
      await tgApi(token, 'sendMessage', {
        chat_id: orders[i].userId,
        text: `📦 وضعیت سفارش <code>${id}</code> به <b>${status}</b> تغییر کرد.`,
        parse_mode: 'HTML'
      });
    }
  }
  return c.json({ success: true });
});

// ─────────────────────── Broadcast ───────────────────────
app.post('/api/broadcast', requireAuth, async (c) => {
  const { text, parse_mode = 'HTML' } = await c.req.json();
  if (!text) return c.json({ error: 'متن الزامی است' }, 400);
  const users = await kvGet(c.env, 'users', {});
  const ids = Object.keys(users).filter(id => !users[id].banned);
  const queue = await kvGet(c.env, 'broadcast:queue', []);
  queue.push({ id: uid(), text, parse_mode, userIds: ids, sent: 0, failed: 0, createdAt: now(), status: 'pending' });
  await kvPut(c.env, 'broadcast:queue', queue);
  return c.json({ success: true, message: `در صف قرار گرفت — ${ids.length} کاربر`, total: ids.length });
});

app.get('/api/broadcast/status', requireAuth, async (c) => c.json(await kvGet(c.env, 'broadcast:queue', [])));

// ─────────────────────── Stats ───────────────────────
app.get('/api/stats', requireAuth, async (c) => {
  const users = Object.values(await kvGet(c.env, 'users', {}));
  const products = await kvGet(c.env, 'products', []);
  const orders = await kvGet(c.env, 'orders', []);
  const today = new Date().toDateString();
  const weekAgo = now() - 7 * 86400000;

  return c.json({
    totalUsers: users.length,
    activeToday: users.filter(u => u.lastSeen && new Date(u.lastSeen).toDateString() === today).length,
    activeWeek: users.filter(u => u.lastSeen && u.lastSeen > weekAgo).length,
    banned: users.filter(u => u.banned).length,
    totalProducts: products.length,
    activeProducts: products.filter(p => p.active !== false).length,
    totalOrders: orders.length,
    pendingOrders: orders.filter(o => o.status === 'pending').length,
    revenue: orders.filter(o => ['paid', 'delivered', 'completed'].includes(o.status)).reduce((s, o) => s + (o.total || 0), 0),
    totalBalance: users.reduce((s, u) => s + (u.balance || 0), 0),
    version: VERSION,
    lastUpdated: new Date().toISOString()
  });
});

// ─────────────────────── Backup / Restore ───────────────────────
app.get('/api/backup', requireAuth, async (c) => {
  const data = {
    version: VERSION,
    exportedAt: new Date().toISOString(),
    settings: await kvGet(c.env, 'settings', DEFAULT_SETTINGS),
    menus: await kvGet(c.env, 'menus', DEFAULT_MENUS),
    products: await kvGet(c.env, 'products', []),
    discounts: await kvGet(c.env, 'discounts', []),
    users: await kvGet(c.env, 'users', {}),
    orders: await kvGet(c.env, 'orders', [])
  };
  return c.json(data);
});

app.post('/api/restore', requireAuth, async (c) => {
  const data = await c.req.json();
  if (data.settings) await kvPut(c.env, 'settings', data.settings);
  if (data.menus) await kvPut(c.env, 'menus', data.menus);
  if (data.products) await kvPut(c.env, 'products', data.products);
  if (data.discounts) await kvPut(c.env, 'discounts', data.discounts);
  if (data.users) await kvPut(c.env, 'users', data.users);
  if (data.orders) await kvPut(c.env, 'orders', data.orders);
  return c.json({ success: true, message: 'بازیابی انجام شد' });
});

// ─────────────────────── Webhook ───────────────────────
app.post('/webhook', async (c) => {
  const secret = c.env.WEBHOOK_SECRET || 'botpanel-secret';
  if (c.req.header('X-Telegram-Bot-Api-Secret-Token') !== secret) return c.text('Forbidden', 403);
  const update = await c.req.json();
  try { await handleUpdate(c.env, update); } catch (e) { console.error('WH', e); }
  return c.text('ok');
});

// ─────────────────────── Bot Logic ───────────────────────
async function handleUpdate(env, update) {
  const token = await getToken(env);
  if (!token) return;

  if (update.message) {
    const msg = update.message;
    const chatId = msg.chat.id;
    const userId = String(msg.from.id);
    const text = (msg.text || '').trim();

    await upsertUser(env, msg.from);
    const settings = await kvGet(env, 'settings', DEFAULT_SETTINGS);
    const users = await kvGet(env, 'users', {});

    if (users[userId]?.banned) {
      await send(token, chatId, '🚫 شما از استفاده از ربات محروم شده‌اید.');
      return;
    }
    if (settings.maintenance && !isAdmin(env, userId)) {
      await send(token, chatId, settings.maintenanceMessage);
      return;
    }

    // Force Join check
    if (settings.forceJoin && settings.forceJoinChannels?.length && !isAdmin(env, userId)) {
      const missing = [];
      for (const ch of settings.forceJoinChannels) {
        try {
          const m = await tgApi(token, 'getChatMember', { chat_id: ch.id || ch.username, user_id: userId });
          if (!['member', 'administrator', 'creator'].includes(m.result?.status)) missing.push(ch);
        } catch { missing.push(ch); }
      }
      if (missing.length) {
        const buttons = missing.map(ch => [{ text: `عضویت در ${ch.title || ch.username}`, url: `https://t.me/${(ch.username || '').replace('@', '')}` }]);
        buttons.push([{ text: '✅ عضو شدم — بررسی', callback_data: 'check_join' }]);
        await tgApi(token, 'sendMessage', {
          chat_id: chatId,
          text: '⚠️ برای استفاده از ربات باید در کانال‌های زیر عضو شوید:',
          reply_markup: { inline_keyboard: buttons }
        });
        return;
      }
    }

    // Commands
    if (text === '/start' || text.startsWith('/start ')) {
      // Welcome bonus
      if (!users[userId]?.joinedAt || (now() - (users[userId].joinedAt || 0) < 3000)) {
        if (settings.welcomeBonus > 0) {
          users[userId] = users[userId] || {};
          users[userId].balance = (users[userId].balance || 0) + settings.welcomeBonus;
          await kvPut(env, 'users', users);
        }
      }
      await sendStart(token, chatId, settings, env);
      return;
    }
    if (text === '/help') { await send(token, chatId, settings.helpMessage); return; }
    if (text === '/id') { await send(token, chatId, `🆔 شناسه شما: <code>${userId}</code>`, 'HTML'); return; }
    if (text === '/wallet' || text === '💰 کیف پول') { await sendWallet(token, chatId, userId, env); return; }
    if (text === '/shop' || text === '🛍 فروشگاه') { await sendShop(token, chatId, env); return; }

    // Admin commands
    if (isAdmin(env, userId)) {
      if (text === '/admin' || text === '/panel') {
        const url = new URL('https://dummy');
        // We can't know exact host easily here; tell user to open panel
        await send(token, chatId, '🛠 برای مدیریت کامل از پنل وب استفاده کنید.\nدستورات ادمین:\n/stats آمار\n/broadcast متن\n/ban USER_ID\n/unban USER_ID');
        return;
      }
      if (text === '/stats') {
        const st = await getQuickStats(env);
        await send(token, chatId, st, 'HTML');
        return;
      }
      if (text.startsWith('/broadcast ')) {
        const msgText = text.slice(11);
        const u = await kvGet(env, 'users', {});
        const ids = Object.keys(u).filter(id => !u[id].banned);
        const queue = await kvGet(env, 'broadcast:queue', []);
        queue.push({ id: uid(), text: msgText, parse_mode: 'HTML', userIds: ids, sent: 0, failed: 0, createdAt: now(), status: 'pending' });
        await kvPut(env, 'broadcast:queue', queue);
        await send(token, chatId, `✅ پیام در صف ارسال قرار گرفت (${ids.length} کاربر)`);
        return;
      }
      if (text.startsWith('/ban ')) {
        const tid = text.split(/\s+/)[1];
        const u = await kvGet(env, 'users', {});
        if (u[tid]) { u[tid].banned = true; await kvPut(env, 'users', u); await send(token, chatId, `کاربر ${tid} محروم شد.`); }
        return;
      }
      if (text.startsWith('/unban ')) {
        const tid = text.split(/\s+/)[1];
        const u = await kvGet(env, 'users', {});
        if (u[tid]) { u[tid].banned = false; await kvPut(env, 'users', u); await send(token, chatId, `محرومیت ${tid} برداشته شد.`); }
        return;
      }
    }
  }

  if (update.callback_query) {
    const cq = update.callback_query;
    const chatId = cq.message.chat.id;
    const data = cq.data || '';
    const userId = String(cq.from.id);
    await upsertUser(env, cq.from);
    await tgApi(token, 'answerCallbackQuery', { callback_query_id: cq.id });

    if (data === 'shop') await sendShop(token, chatId, env);
    else if (data === 'help') {
      const s = await kvGet(env, 'settings', DEFAULT_SETTINGS);
      await send(token, chatId, s.helpMessage);
    }
    else if (data === 'profile') await sendProfile(token, chatId, userId, env);
    else if (data === 'wallet') await sendWallet(token, chatId, userId, env);
    else if (data === 'support') {
      const s = await kvGet(env, 'settings', DEFAULT_SETTINGS);
      await send(token, chatId, s.supportUsername ? `📞 پشتیبانی: @${s.supportUsername}` : 'پشتیبانی تعریف نشده');
    }
    else if (data === 'discount') await send(token, chatId, '🎁 کد تخفیف خود را ارسال کنید یا از پنل ادمین کد بسازید.');
    else if (data === 'check_join') {
      // re-trigger start logic roughly
      await send(token, chatId, 'در حال بررسی عضویت... دوباره /start را بزنید.');
    }
    else if (data.startsWith('buy:')) {
      const pid = data.split(':')[1];
      await handleBuy(token, chatId, userId, pid, env);
    }
    else if (data.startsWith('pay_balance:')) {
      const oid = data.split(':')[1];
      await payWithBalance(token, chatId, userId, oid, env);
    }
  }
}

async function upsertUser(env, from) {
  const users = await kvGet(env, 'users', {});
  const id = String(from.id);
  const ex = users[id] || {};
  users[id] = {
    ...ex,
    id,
    first_name: from.first_name,
    last_name: from.last_name || '',
    username: from.username || '',
    language_code: from.language_code || 'fa',
    lastSeen: now(),
    joinedAt: ex.joinedAt || now(),
    balance: ex.balance || 0
  };
  await kvPut(env, 'users', users);
}

async function send(token, chatId, text, parse_mode = null, extra = {}) {
  const body = { chat_id: chatId, text, ...extra };
  if (parse_mode) body.parse_mode = parse_mode;
  return tgApi(token, 'sendMessage', body);
}

async function sendStart(token, chatId, settings, env) {
  const menus = await kvGet(env, 'menus', DEFAULT_MENUS);
  const main = menus.find(m => m.id === 'main') || DEFAULT_MENUS[0];
  const keyboard = {
    inline_keyboard: (main.buttons || []).map(row =>
      row.map(b => b.url ? { text: b.text, url: b.url } : { text: b.text, callback_data: b.callback || b.text })
    )
  };
  await tgApi(token, 'sendMessage', {
    chat_id: chatId,
    text: settings.startMessage || 'سلام!',
    reply_markup: keyboard
  });
}

async function sendShop(token, chatId, env) {
  const products = (await kvGet(env, 'products', [])).filter(p => p.active !== false);
  if (!products.length) return send(token, chatId, '🛍 در حال حاضر محصولی موجود نیست.');

  let text = '🛍 <b>فروشگاه</b>\n\n';
  const buttons = [];
  for (const p of products.slice(0, 12)) {
    const stock = p.stock < 0 ? 'نامحدود' : `موجودی: ${p.stock}`;
    text += `• <b>${p.name}</b>\n  ${faNum(p.price)} تومان — ${stock}\n`;
    if (p.description) text += `  <i>${p.description.slice(0, 80)}</i>\n`;
    text += '\n';
    buttons.push([{ text: `خرید ${p.name} — ${faNum(p.price)}`, callback_data: `buy:${p.id}` }]);
  }
  await tgApi(token, 'sendMessage', {
    chat_id: chatId, text, parse_mode: 'HTML',
    reply_markup: { inline_keyboard: buttons }
  });
}

async function sendProfile(token, chatId, userId, env) {
  const users = await kvGet(env, 'users', {});
  const u = users[userId] || {};
  const text = `👤 <b>پروفایل شما</b>\n\n` +
    `نام: ${u.first_name || '-'} ${u.last_name || ''}\n` +
    `یوزرنیم: @${u.username || '-'}\n` +
    `شناسه: <code>${userId}</code>\n` +
    `موجودی: <b>${faNum(u.balance || 0)}</b> تومان\n` +
    `عضویت: ${u.joinedAt ? new Date(u.joinedAt).toLocaleDateString('fa-IR') : '-'}`;
  await send(token, chatId, text, 'HTML');
}

async function sendWallet(token, chatId, userId, env) {
  const users = await kvGet(env, 'users', {});
  const u = users[userId] || {};
  await send(token, chatId, `💰 <b>کیف پول</b>\n\nموجودی فعلی: <b>${faNum(u.balance || 0)}</b> تومان\n\nبرای افزایش موجودی با پشتیبانی در ارتباط باشید.`, 'HTML');
}

async function handleBuy(token, chatId, userId, productId, env) {
  const products = await kvGet(env, 'products', []);
  const product = products.find(p => p.id === productId);
  if (!product) return send(token, chatId, 'محصول یافت نشد.');
  if (product.stock === 0) return send(token, chatId, 'موجودی این محصول تمام شده است.');

  const orders = await kvGet(env, 'orders', []);
  const order = {
    id: uid(),
    userId,
    productId,
    productName: product.name,
    price: product.price,
    total: product.price,
    status: 'pending',
    createdAt: now()
  };
  orders.push(order);
  await kvPut(env, 'orders', orders);

  if (product.stock > 0) {
    product.stock -= 1;
    await kvPut(env, 'products', products);
  }

  const users = await kvGet(env, 'users', {});
  const balance = users[userId]?.balance || 0;

  const buttons = [];
  if (balance >= product.price) {
    buttons.push([{ text: `پرداخت از کیف پول (${faNum(balance)})`, callback_data: `pay_balance:${order.id}` }]);
  }
  buttons.push([{ text: '📞 تماس با پشتیبانی برای پرداخت', callback_data: 'support' }]);

  await tgApi(token, 'sendMessage', {
    chat_id: chatId,
    text: `🛒 سفارش ثبت شد\n\nمحصول: <b>${product.name}</b>\nمبلغ: <b>${faNum(product.price)}</b> تومان\nکد سفارش: <code>${order.id}</code>\n\nروش پرداخت را انتخاب کنید:`,
    parse_mode: 'HTML',
    reply_markup: { inline_keyboard: buttons }
  });

  // Notify admins
  const settings = await kvGet(env, 'settings', DEFAULT_SETTINGS);
  if (settings.orderNotifyAdmin) {
    const adminIds = (env.ADMIN_IDS || '').split(',').map(s => s.trim()).filter(Boolean);
    for (const aid of adminIds) {
      await send(token, aid, `🆕 سفارش جدید\n${product.name} — ${faNum(product.price)} تومان\nکاربر: ${userId}\nکد: ${order.id}`);
    }
  }
}

async function payWithBalance(token, chatId, userId, orderId, env) {
  const orders = await kvGet(env, 'orders', []);
  const order = orders.find(o => o.id === orderId);
  if (!order || order.status !== 'pending') return send(token, chatId, 'سفارش معتبر نیست.');
  if (order.userId !== userId) return send(token, chatId, 'این سفارش مال شما نیست.');

  const users = await kvGet(env, 'users', {});
  const u = users[userId];
  if (!u || (u.balance || 0) < order.total) return send(token, chatId, 'موجودی کافی نیست.');

  u.balance -= order.total;
  order.status = 'paid';
  order.paidAt = now();
  order.payMethod = 'balance';
  await kvPut(env, 'users', users);
  await kvPut(env, 'orders', orders);

  // Digital delivery
  const products = await kvGet(env, 'products', []);
  const product = products.find(p => p.id === order.productId);
  let extra = '';
  if (product?.digital && product.deliveryText) {
    extra = `\n\n📦 محتوای محصول:\n${product.deliveryText}`;
    order.status = 'delivered';
    await kvPut(env, 'orders', orders);
  }

  await send(token, chatId, `✅ پرداخت موفق\nمبلغ ${faNum(order.total)} تومان از کیف پول کم شد.\nموجودی باقی‌مانده: ${faNum(u.balance)} تومان${extra}`, 'HTML');
}

async function getQuickStats(env) {
  const users = Object.values(await kvGet(env, 'users', {}));
  const orders = await kvGet(env, 'orders', []);
  const today = new Date().toDateString();
  return `📊 <b>آمار سریع</b>\n\n` +
    `کاربران: ${users.length}\n` +
    `فعال امروز: ${users.filter(u => u.lastSeen && new Date(u.lastSeen).toDateString() === today).length}\n` +
    `سفارش‌ها: ${orders.length}\n` +
    `درآمد: ${faNum(orders.filter(o => ['paid','delivered','completed'].includes(o.status)).reduce((s,o)=>s+(o.total||0),0))} تومان`;
}

// ─────────────────────── Cron ───────────────────────
async function processBroadcastQueue(env) {
  const queue = await kvGet(env, 'broadcast:queue', []);
  const job = queue.find(q => q.status === 'pending');
  if (!job) return;
  const token = await getToken(env);
  if (!token) return;

  const batch = job.userIds.splice(0, 25);
  for (const id of batch) {
    try {
      await send(token, id, job.text, job.parse_mode);
      job.sent++;
    } catch { job.failed++; }
  }
  if (job.userIds.length === 0) job.status = 'done';
  await kvPut(env, 'broadcast:queue', queue);
}

// ─────────────────────── Panel HTML (rich) ───────────────────────
function panelHtml(env) {
  const title = env?.PANEL_TITLE || 'BotPanel Pro';
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>${title} v${VERSION}</title>
<script src="https://cdn.tailwindcss.com"></script>
<script>tailwind.config={darkMode:'class',theme:{extend:{colors:{primary:{500:'#3b82f6',600:'#2563eb',700:'#1d4ed8'},surface:{800:'#1e293b',900:'#0f172a',950:'#020617'}}}}}</script>
<style>
@import url('https://fonts.googleapis.com/css2?family=Vazirmatn:wght@300;400;500;600;700&display=swap');
body{font-family:'Vazirmatn',system-ui,sans-serif}
.glass{background:rgba(30,41,59,.75);backdrop-filter:blur(14px)}
.tab-btn.active{background:#1e293b}
</style>
</head>
<body class="bg-surface-950 text-slate-100 min-h-screen">
<div id="app">
  <!-- LOGIN -->
  <div id="login-view" class="min-h-screen flex items-center justify-center p-4">
    <div class="w-full max-w-md">
      <div class="text-center mb-8">
        <div class="inline-flex w-16 h-16 rounded-2xl bg-primary-600 items-center justify-center mb-4">
          <svg class="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 19l9 2-9-18-9 18 9-2zm0 0v-8"/></svg>
        </div>
        <h1 class="text-2xl font-bold">${title}</h1>
        <p class="text-slate-400 mt-1 text-sm">نسخه ${VERSION} — پنل مدیریت پیشرفته</p>
      </div>
      <div class="glass rounded-2xl p-6 border border-slate-700/50">
        <label class="block text-sm text-slate-400 mb-2">رمز عبور</label>
        <input id="password" type="password" class="w-full bg-slate-800/80 border border-slate-600 rounded-xl px-4 py-3 focus:outline-none focus:ring-2 focus:ring-primary-500" placeholder="••••••••"/>
        <button id="login-btn" class="w-full mt-4 bg-primary-600 hover:bg-primary-700 text-white font-medium py-3 rounded-xl transition">ورود به پنل</button>
        <p id="login-error" class="text-red-400 text-sm mt-3 hidden"></p>
      </div>
      <p class="text-center text-slate-500 text-xs mt-6">Cloudflare Workers • Single File</p>
    </div>
  </div>

  <!-- DASHBOARD -->
  <div id="dashboard-view" class="hidden">
    <header class="border-b border-slate-800 bg-surface-900/90 sticky top-0 z-50">
      <div class="max-w-7xl mx-auto px-4 py-3 flex items-center justify-between">
        <div class="flex items-center gap-3">
          <div class="w-9 h-9 rounded-xl bg-primary-600 flex items-center justify-center">
            <svg class="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 19l9 2-9-18-9 18 9-2zm0 0v-8"/></svg>
          </div>
          <div>
            <span class="font-bold">${title}</span>
            <span class="text-xs text-slate-500 mr-2">v${VERSION}</span>
          </div>
        </div>
        <div class="flex items-center gap-3">
          <span id="bot-status" class="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-400">...</span>
          <button id="logout-btn" class="text-sm text-slate-400 hover:text-white">خروج</button>
        </div>
      </div>
    </header>

    <div class="max-w-7xl mx-auto px-4 py-6 flex gap-6">
      <aside class="w-52 flex-shrink-0 hidden md:block">
        <nav class="space-y-1 text-sm">
          <button data-tab="overview" class="tab-btn active w-full text-right px-4 py-2.5 rounded-xl">📊 داشبورد</button>
          <button data-tab="settings" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl">⚙️ تنظیمات</button>
          <button data-tab="menus" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl">🎛 منوها</button>
          <button data-tab="products" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl">🛍 محصولات</button>
          <button data-tab="discounts" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl">🎁 تخفیف‌ها</button>
          <button data-tab="orders" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl">📦 سفارش‌ها</button>
          <button data-tab="users" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl">👥 کاربران</button>
          <button data-tab="broadcast" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl">📢 همگانی</button>
          <button data-tab="bot" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl">🤖 ربات</button>
          <button data-tab="backup" class="tab-btn w-full text-right px-4 py-2.5 rounded-xl">💾 پشتیبان</button>
        </nav>
      </aside>

      <main class="flex-1 min-w-0 space-y-4">
        <!-- OVERVIEW -->
        <section id="tab-overview" class="tab-content">
          <h2 class="text-xl font-bold mb-4">داشبورد</h2>
          <div class="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-5">
            <div class="glass rounded-2xl p-4 border border-slate-700/50"><p class="text-slate-400 text-xs">کل کاربران</p><p id="stat-users" class="text-2xl font-bold mt-1">-</p></div>
            <div class="glass rounded-2xl p-4 border border-slate-700/50"><p class="text-slate-400 text-xs">فعال امروز</p><p id="stat-today" class="text-2xl font-bold mt-1">-</p></div>
            <div class="glass rounded-2xl p-4 border border-slate-700/50"><p class="text-slate-400 text-xs">سفارش‌ها</p><p id="stat-orders" class="text-2xl font-bold mt-1">-</p></div>
            <div class="glass rounded-2xl p-4 border border-slate-700/50"><p class="text-slate-400 text-xs">درآمد</p><p id="stat-revenue" class="text-2xl font-bold mt-1">-</p></div>
          </div>
          <div class="grid grid-cols-2 gap-3 mb-5">
            <div class="glass rounded-2xl p-4 border border-slate-700/50"><p class="text-slate-400 text-xs">فعال هفته</p><p id="stat-week" class="text-xl font-bold mt-1">-</p></div>
            <div class="glass rounded-2xl p-4 border border-slate-700/50"><p class="text-slate-400 text-xs">موجودی کل کاربران</p><p id="stat-balance" class="text-xl font-bold mt-1">-</p></div>
          </div>
          <div class="glass rounded-2xl p-5 border border-slate-700/50 text-sm text-slate-300">
            <h3 class="font-semibold mb-2">شروع سریع</h3>
            <ol class="list-decimal list-inside space-y-1">
              <li>بخش «ربات» → توکن را وارد و وب‌هوک را تنظیم کنید.</li>
              <li>ADMIN_IDS را در Secrets با آیدی عددی خودتان پر کنید تا دستورات ادمین کار کند.</li>
              <li>محصول و کد تخفیف بسازید، منو را ویرایش کنید.</li>
              <li>از /start در تلگرام تست بگیرید.</li>
            </ol>
          </div>
        </section>

        <!-- SETTINGS -->
        <section id="tab-settings" class="tab-content hidden">
          <h2 class="text-xl font-bold mb-4">تنظیمات</h2>
          <div class="glass rounded-2xl p-5 border border-slate-700/50 space-y-4">
            <div><label class="text-sm text-slate-400">نام ربات</label><input id="set-botName" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5"/></div>
            <div><label class="text-sm text-slate-400">پیام /start</label><textarea id="set-startMessage" rows="3" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5"></textarea></div>
            <div><label class="text-sm text-slate-400">پیام راهنما</label><textarea id="set-helpMessage" rows="3" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5"></textarea></div>
            <div><label class="text-sm text-slate-400">یوزرنیم پشتیبانی (بدون @)</label><input id="set-supportUsername" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5"/></div>
            <div><label class="text-sm text-slate-400">اعتبار هدیه عضویت (تومان)</label><input id="set-welcomeBonus" type="number" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5"/></div>
            <div class="flex items-center gap-2"><input type="checkbox" id="set-maintenance"/><label>حالت تعمیر و نگهداری</label></div>
            <div class="flex items-center gap-2"><input type="checkbox" id="set-forceJoin"/><label>اجبار عضویت در کانال</label></div>
            <div><label class="text-sm text-slate-400">کانال‌های اجباری (JSON)</label><textarea id="set-forceJoinChannels" rows="2" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5 font-mono text-sm" dir="ltr" placeholder='[{"username":"mychannel","title":"کانال من"}]'></textarea></div>
            <button id="save-settings" class="bg-primary-600 hover:bg-primary-700 px-6 py-2.5 rounded-xl font-medium">ذخیره</button>
          </div>
        </section>

        <!-- MENUS -->
        <section id="tab-menus" class="tab-content hidden">
          <h2 class="text-xl font-bold mb-4">منوها</h2>
          <div class="glass rounded-2xl p-5 border border-slate-700/50">
            <p class="text-sm text-slate-400 mb-2">ساختار JSON منوی اینلاین. هر دکمه می‌تواند <code>callback</code> یا <code>url</code> داشته باشد.</p>
            <textarea id="menus-json" rows="16" class="w-full bg-slate-800 border border-slate-600 rounded-xl px-4 py-3 font-mono text-sm" dir="ltr"></textarea>
            <button id="save-menus" class="mt-3 bg-primary-600 hover:bg-primary-700 px-6 py-2.5 rounded-xl">ذخیره منوها</button>
          </div>
        </section>

        <!-- PRODUCTS -->
        <section id="tab-products" class="tab-content hidden">
          <div class="flex justify-between items-center mb-4">
            <h2 class="text-xl font-bold">محصولات</h2>
            <button id="add-product-btn" class="bg-primary-600 hover:bg-primary-700 px-4 py-2 rounded-xl text-sm">+ محصول جدید</button>
          </div>
          <div id="products-list" class="space-y-3"></div>
        </section>

        <!-- DISCOUNTS -->
        <section id="tab-discounts" class="tab-content hidden">
          <div class="flex justify-between items-center mb-4">
            <h2 class="text-xl font-bold">کدهای تخفیف</h2>
            <button id="add-discount-btn" class="bg-primary-600 hover:bg-primary-700 px-4 py-2 rounded-xl text-sm">+ کد جدید</button>
          </div>
          <div id="discounts-list" class="space-y-3"></div>
        </section>

        <!-- ORDERS -->
        <section id="tab-orders" class="tab-content hidden">
          <h2 class="text-xl font-bold mb-4">سفارش‌ها</h2>
          <div id="orders-list" class="space-y-3"></div>
        </section>

        <!-- USERS -->
        <section id="tab-users" class="tab-content hidden">
          <div class="flex justify-between items-center mb-4">
            <h2 class="text-xl font-bold">کاربران</h2>
            <button id="export-users" class="text-sm bg-slate-700 hover:bg-slate-600 px-3 py-1.5 rounded-lg">خروجی JSON</button>
          </div>
          <div id="users-list" class="space-y-2"></div>
        </section>

        <!-- BROADCAST -->
        <section id="tab-broadcast" class="tab-content hidden">
          <h2 class="text-xl font-bold mb-4">ارسال همگانی</h2>
          <div class="glass rounded-2xl p-5 border border-slate-700/50 space-y-4">
            <textarea id="broadcast-text" rows="5" class="w-full bg-slate-800 border border-slate-600 rounded-xl px-4 py-3" placeholder="متن پیام (HTML مجاز است)"></textarea>
            <button id="send-broadcast" class="bg-primary-600 hover:bg-primary-700 px-6 py-2.5 rounded-xl">ارسال به صف</button>
            <div id="broadcast-status" class="text-sm text-slate-400"></div>
          </div>
        </section>

        <!-- BOT -->
        <section id="tab-bot" class="tab-content hidden">
          <h2 class="text-xl font-bold mb-4">اتصال ربات</h2>
          <div class="glass rounded-2xl p-5 border border-slate-700/50 space-y-4">
            <div><label class="text-sm text-slate-400">توکن ربات</label><input id="bot-token" type="password" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5" dir="ltr" placeholder="123456:AAH..."/></div>
            <div class="flex flex-wrap gap-2">
              <button id="connect-bot" class="bg-primary-600 hover:bg-primary-700 px-5 py-2.5 rounded-xl">تست و ذخیره</button>
              <button id="set-webhook" class="bg-slate-700 hover:bg-slate-600 px-5 py-2.5 rounded-xl">تنظیم وب‌هوک</button>
              <button id="del-webhook" class="bg-slate-700 hover:bg-slate-600 px-5 py-2.5 rounded-xl">حذف وب‌هوک</button>
            </div>
            <div id="bot-info" class="text-sm text-slate-300 whitespace-pre-wrap"></div>
          </div>
          <div class="mt-5 glass rounded-2xl p-5 border border-slate-700/50">
            <h3 class="font-semibold mb-3">تغییر رمز پنل</h3>
            <input id="current-password" type="password" class="w-full bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5 mb-2" placeholder="رمز فعلی"/>
            <input id="new-password" type="password" class="w-full bg-slate-800 border border-slate-600 rounded-xl px-4 py-2.5 mb-3" placeholder="رمز جدید"/>
            <button id="change-pass" class="bg-slate-700 hover:bg-slate-600 px-5 py-2.5 rounded-xl text-sm">تغییر رمز</button>
          </div>
        </section>

        <!-- BACKUP -->
        <section id="tab-backup" class="tab-content hidden">
          <h2 class="text-xl font-bold mb-4">پشتیبان‌گیری و بازیابی</h2>
          <div class="glass rounded-2xl p-5 border border-slate-700/50 space-y-4">
            <button id="do-backup" class="bg-primary-600 hover:bg-primary-700 px-5 py-2.5 rounded-xl">دانلود بکاپ کامل (JSON)</button>
            <div>
              <label class="text-sm text-slate-400">بازیابی از فایل JSON</label>
              <textarea id="restore-json" rows="6" class="w-full mt-1 bg-slate-800 border border-slate-600 rounded-xl px-4 py-3 font-mono text-xs" dir="ltr" placeholder="محتوای فایل بکاپ را اینجا بچسبانید"></textarea>
              <button id="do-restore" class="mt-2 bg-amber-600 hover:bg-amber-700 px-5 py-2.5 rounded-xl text-sm">بازیابی</button>
            </div>
          </div>
        </section>
      </main>
    </div>
  </div>
</div>

<script>
const $ = s => document.querySelector(s);
const $ = s => document.querySelectorAll(s);

async function api(path, opts = {}) {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  const res = await fetch('/api' + path, {
    credentials: 'same-origin',
    ...opts,
    headers
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== '/login') location.reload();
  return { ok: res.ok, status: res.status, data };
}

$('#login-btn').onclick = async () => {
  const { ok, data } = await api('/login', {
    method: 'POST',
    body: JSON.stringify({ password: $('#password').value })
  });
  if (ok) {
    $('#password').value = '';
    showDash(data.mustChangePassword);
  } else {
    $('#login-error').textContent = data.error || 'خطا';
    $('#login-error').classList.remove('hidden');
  }
};
$('#password').onkeydown = e => { if (e.key === 'Enter') $('#login-btn').click(); };

function showDash(mustChangePassword = false) {
  $('#login-view').classList.add('hidden');
  $('#dashboard-view').classList.remove('hidden');
  if (mustChangePassword) {
    document.querySelector('[data-tab="bot"]').click();
    alert('برای ادامه کار، ابتدا رمز مدیر را به حداقل ۱۲ کاراکتر تغییر دهید.');
    return;
  }
  loadOverview(); checkBot();
}

$$('.tab-btn').forEach(btn => {
  btn.onclick = () => {
    $$('.tab-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    $$('.tab-content').forEach(t => t.classList.add('hidden'));
    $('#tab-' + btn.dataset.tab).classList.remove('hidden');
    const loaders = { overview: loadOverview, settings: loadSettings, menus: loadMenus, products: loadProducts, discounts: loadDiscounts, orders: loadOrders, users: loadUsers, bot: checkBot };
    if (loaders[btn.dataset.tab]) loaders[btn.dataset.tab]();
  };
});

$('#logout-btn').onclick = async () => {
  await api('/logout', { method: 'POST' });
  location.reload();
};

async function loadOverview() {
  const { data } = await api('/stats');
  $('#stat-users').textContent = data.totalUsers ?? '-';
  $('#stat-today').textContent = data.activeToday ?? '-';
  $('#stat-orders').textContent = data.totalOrders ?? '-';
  $('#stat-revenue').textContent = (data.revenue ?? 0).toLocaleString('fa-IR');
  $('#stat-week').textContent = data.activeWeek ?? '-';
  $('#stat-balance').textContent = (data.totalBalance ?? 0).toLocaleString('fa-IR');
}

async function loadSettings() {
  const { data } = await api('/settings');
  $('#set-botName').value = data.botName || '';
  $('#set-startMessage').value = data.startMessage || '';
  $('#set-helpMessage').value = data.helpMessage || '';
  $('#set-supportUsername').value = data.supportUsername || '';
  $('#set-welcomeBonus').value = data.welcomeBonus || 0;
  $('#set-maintenance').checked = !!data.maintenance;
  $('#set-forceJoin').checked = !!data.forceJoin;
  $('#set-forceJoinChannels').value = JSON.stringify(data.forceJoinChannels || [], null, 0);
}
$('#save-settings').onclick = async () => {
  let channels = [];
  try { channels = JSON.parse($('#set-forceJoinChannels').value || '[]'); } catch {}
  await api('/settings', { method: 'POST', body: JSON.stringify({
    botName: $('#set-botName').value,
    startMessage: $('#set-startMessage').value,
    helpMessage: $('#set-helpMessage').value,
    supportUsername: $('#set-supportUsername').value,
    welcomeBonus: Number($('#set-welcomeBonus').value) || 0,
    maintenance: $('#set-maintenance').checked,
    forceJoin: $('#set-forceJoin').checked,
    forceJoinChannels: channels
  })});
  alert('ذخیره شد');
};

async function loadMenus() {
  const { data } = await api('/menus');
  $('#menus-json').value = JSON.stringify(data, null, 2);
}
$('#save-menus').onclick = async () => {
  try {
    await api('/menus', { method: 'POST', body: $('#menus-json').value });
    alert('منوها ذخیره شد');
  } catch { alert('JSON نامعتبر'); }
};

async function loadProducts() {
  const { data } = await api('/products');
  const el = $('#products-list');
  if (!data.length) { el.innerHTML = '<p class="text-slate-400">محصولی نیست</p>'; return; }
  el.innerHTML = data.map(p => \`
    <div class="glass rounded-xl p-4 border border-slate-700/50 flex justify-between items-start gap-3">
      <div>
        <p class="font-medium">\${p.name} \${p.digital ? '📎' : ''}</p>
        <p class="text-sm text-slate-400">\${(p.price||0).toLocaleString('fa-IR')} تومان • موجودی: \${p.stock < 0 ? '∞' : p.stock} • \${p.category || ''}</p>
        \${p.description ? \`<p class="text-xs text-slate-500 mt-1">\${p.description.slice(0,100)}</p>\` : ''}
      </div>
      <button onclick="delProduct('\${p.id}')" class="text-red-400 text-sm shrink-0">حذف</button>
    </div>\`).join('');
}
window.delProduct = async id => { if (confirm('حذف؟')) { await api('/products/' + id, { method: 'DELETE' }); loadProducts(); } };
$('#add-product-btn').onclick = async () => {
  const name = prompt('نام محصول:'); if (!name) return;
  const price = Number(prompt('قیمت تومان:', '0')) || 0;
  const digital = confirm('محصول دیجیتال است؟ (تحویل متنی)');
  const deliveryText = digital ? (prompt('متن/کد تحویل خودکار:') || '') : '';
  await api('/products', { method: 'POST', body: JSON.stringify({ name, price, stock: -1, digital, deliveryText }) });
  loadProducts();
};

async function loadDiscounts() {
  const { data } = await api('/discounts');
  const el = $('#discounts-list');
  if (!data.length) { el.innerHTML = '<p class="text-slate-400">کدی نیست</p>'; return; }
  el.innerHTML = data.map(d => \`
    <div class="glass rounded-xl p-4 border border-slate-700/50 flex justify-between">
      <div><span class="font-mono font-bold">\${d.code}</span> — \${d.type === 'percent' ? d.value + '%' : d.value + ' تومان'} (استفاده: \${d.used}/\${d.maxUses || '∞'})</div>
      <button onclick="delDiscount('\${d.id}')" class="text-red-400 text-sm">حذف</button>
    </div>\`).join('');
}
window.delDiscount = async id => { if (confirm('حذف؟')) { await api('/discounts/' + id, { method: 'DELETE' }); loadDiscounts(); } };
$('#add-discount-btn').onclick = async () => {
  const code = prompt('کد تخفیف (مثلاً OFF20):'); if (!code) return;
  const value = Number(prompt('مقدار (درصد یا مبلغ):', '10')) || 0;
  const type = confirm('درصدی باشد؟ (Cancel = مبلغ ثابت)') ? 'percent' : 'fixed';
  await api('/discounts', { method: 'POST', body: JSON.stringify({ code, value, type }) });
  loadDiscounts();
};

async function loadOrders() {
  const { data } = await api('/orders');
  const el = $('#orders-list');
  if (!data.length) { el.innerHTML = '<p class="text-slate-400">سفارشی نیست</p>'; return; }
  el.innerHTML = data.map(o => \`
    <div class="glass rounded-xl p-4 border border-slate-700/50">
      <div class="flex justify-between items-center">
        <span class="font-medium">\${o.productName}</span>
        <select onchange="setOrderStatus('\${o.id}', this.value)" class="bg-slate-800 text-sm rounded-lg px-2 py-1 border border-slate-600">
          \${['pending','paid','delivered','cancelled','completed'].map(s => \`<option value="\${s}" \${o.status===s?'selected':''}>\${s}</option>\`).join('')}
        </select>
      </div>
      <p class="text-sm text-slate-400 mt-1">\${(o.total||0).toLocaleString('fa-IR')} تومان • کاربر \${o.userId} • \${new Date(o.createdAt).toLocaleString('fa-IR')}</p>
    </div>\`).join('');
}
window.setOrderStatus = async (id, status) => { await api('/orders/' + id + '/status', { method: 'POST', body: JSON.stringify({ status }) }); };

async function loadUsers() {
  const { data } = await api('/users');
  const el = $('#users-list');
  el.innerHTML = (data.users || []).map(u => \`
    <div class="glass rounded-xl px-4 py-3 border border-slate-700/50 flex justify-between items-center gap-2">
      <div class="min-w-0">
        <span class="font-medium">\${u.first_name||''} \${u.last_name||''}</span>
        <span class="text-slate-400 text-sm"> @\${u.username||'-'} • \${u.id}</span>
        <span class="text-xs text-emerald-400 mr-2">\${(u.balance||0).toLocaleString('fa-IR')} ت</span>
        \${u.banned ? '<span class="text-red-400 text-xs">محروم</span>' : ''}
      </div>
      <div class="flex gap-1 shrink-0">
        <button onclick="addBalance('\${u.id}')" class="text-xs px-2 py-1 rounded bg-slate-700">+</button>
        <button onclick="toggleBan('\${u.id}', \${!!u.banned})" class="text-xs px-2 py-1 rounded \${u.banned?'bg-green-900/50 text-green-400':'bg-red-900/50 text-red-400'}">\${u.banned?'رفع':'بن'}</button>
      </div>
    </div>\`).join('') || '<p class="text-slate-400">کاربری نیست</p>';
}
window.toggleBan = async (id, banned) => { await api('/users/' + id + (banned ? '/unban' : '/ban'), { method: 'POST' }); loadUsers(); };
window.addBalance = async id => {
  const amount = Number(prompt('مقدار (مثبت یا منفی):'));
  if (isNaN(amount)) return;
  await api('/users/' + id + '/balance', { method: 'POST', body: JSON.stringify({ amount, note: 'پنل' }) });
  loadUsers();
};
$('#export-users').onclick = async () => {
  const { data } = await api('/users/export');
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'users-export.json'; a.click();
};

$('#send-broadcast').onclick = async () => {
  const text = $('#broadcast-text').value.trim();
  if (!text) return alert('متن را وارد کنید');
  const { data } = await api('/broadcast', { method: 'POST', body: JSON.stringify({ text }) });
  $('#broadcast-status').textContent = data.message || 'انجام شد';
};

async function checkBot() {
  const { data } = await api('/bot/info');
  const el = $('#bot-status');
  if (data.connected) {
    el.textContent = '@' + data.bot.username;
    el.className = 'text-xs px-2.5 py-1 rounded-full bg-green-900/50 text-green-400';
    let info = \`ربات: <b>@\${data.bot.username}</b> (\${data.bot.first_name})\\n\`;
    if (data.webhook) info += \`وب‌هوک: \${data.webhook.url || 'تنظیم نشده'}\\nدر صف: \${data.webhook.pending_update_count || 0}\`;
    $('#bot-info').innerHTML = info;
  } else {
    el.textContent = 'متصل نیست';
    el.className = 'text-xs px-2.5 py-1 rounded-full bg-red-900/50 text-red-400';
    $('#bot-info').textContent = '';
  }
}
$('#connect-bot').onclick = async () => {
  const t = $('#bot-token').value.trim();
  if (!t) return alert('توکن را وارد کنید');
  const { ok, data } = await api('/bot/connect', { method: 'POST', body: JSON.stringify({ token: t }) });
  alert(ok ? 'متصل شد: @' + data.bot.username : (data.error || 'خطا'));
  checkBot();
};
$('#set-webhook').onclick = async () => {
  const { data } = await api('/bot/set-webhook', { method: 'POST' });
  alert(data.ok ? 'وب‌هوک تنظیم شد' : (data.description || JSON.stringify(data)));
  checkBot();
};
$('#del-webhook').onclick = async () => {
  const { data } = await api('/bot/delete-webhook', { method: 'POST' });
  alert(data.ok ? 'وب‌هوک حذف شد' : 'خطا');
  checkBot();
};
$('#change-pass').onclick = async () => {
  const { ok, data } = await api('/change-password', { method: 'POST', body: JSON.stringify({ current: $('#current-password').value, newPassword: $('#new-password').value }) });
  alert(ok ? data.message : (data.error || 'خطا'));
};

$('#do-backup').onclick = async () => {
  const { data } = await api('/backup');
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'botpanel-backup-' + Date.now() + '.json'; a.click();
};
$('#do-restore').onclick = async () => {
  try {
    const data = JSON.parse($('#restore-json').value);
    if (!confirm('بازیابی همه داده‌ها؟ این کار داده‌های فعلی را جایگزین می‌کند.')) return;
    const res = await api('/restore', { method: 'POST', body: JSON.stringify(data) });
    alert(res.data.message || 'انجام شد');
  } catch { alert('JSON نامعتبر'); }
};

api('/me').then(({ ok, data }) => {
  if (ok) showDash(!!data.mustChangePassword);
});
</script>
</body>
</html>`;
}

function miniAppHtml() {
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl"><head>
<meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>فروشگاه</title>
<script src="https://cdn.tailwindcss.com"></script>
<script src="https://telegram.org/js/telegram-web-app.js"></script>
<style>body{font-family:system-ui;background:#0f172a;color:#e2e8f0;margin:0;padding:16px}</style>
</head><body>
<h1 class="text-xl font-bold mb-2">🛍 فروشگاه</h1>
<p class="text-slate-400 text-sm mb-4">مینی‌اپ مشتری — می‌توانید این صفحه را کامل‌تر کنید.</p>
<div id="list" class="space-y-2 text-sm text-slate-300">در حال بارگذاری...</div>
<script>
if (window.Telegram?.WebApp) { Telegram.WebApp.ready(); Telegram.WebApp.expand(); }
document.getElementById('list').textContent = 'از ربات /shop را بزنید یا این بخش را به API محصولات متصل کنید.';
</script>
</body></html>`;
}

// ─────────────────────── Export ───────────────────────
export default {
  async fetch(request, env, ctx) {
    return app.fetch(request, env, ctx);
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(processBroadcastQueue(env));
  }
};
