// Toppers Designer server (Cloudflare Worker)
// Bakeries sign up, pay a monthly subscription with Stripe, and get their own designer page.
// Customer orders (details + print PDF + images) are stored here; staff log in to see them.
//
// Storage: D1 database "DB" (bakeries, orders), KV namespace "FILES" (logo-free order files).
// Secrets: STRIPE_SECRET_KEY (no key = test mode: bakeries go live without paying),
//          ADMIN_PASSWORD (for the admin page).

const ORDER_FILE_DAYS = 120;          // order files are kept this long
const MAX_FILE = 20 * 1024 * 1024;    // per file
const RESERVED = ['signup', 'staff', 'admin', 'api', 'logos', 'index', 'demo', 'server', 'www', 'mannings', 'oconnors',
  'pettitts', 'molloys', 'happyfamily', 'kcpeaches', 'rollingdonut', 'royale', 'valerie', 'bread41', '_preview'];

export default {
  async fetch(req, env, ctx) {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors() });
    try {
      const res = await route(req, env, ctx);
      const h = new Headers(res.headers);
      for (const [k, v] of Object.entries(cors())) h.set(k, v);
      return new Response(res.body, { status: res.status, headers: h });
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message }, e.status);
      console.error(e && e.stack || e);
      return json({ error: 'Something went wrong on our side. Please try again.' }, 500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(checkSubscriptions(env));
  }
};

class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
function fail(status, msg) { throw new HttpError(status, msg); }
function cors() {
  return { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,PUT,OPTIONS',
           'Access-Control-Allow-Headers': 'Content-Type,Authorization,X-Admin', 'Access-Control-Max-Age': '86400' };
}
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}
const now = () => new Date().toISOString();

async function route(req, env, ctx) {
  const url = new URL(req.url);
  const p = url.pathname.replace(/\/+$/, '');
  const m = (re) => p.match(re);
  let r;
  if (req.method === 'GET' && p === '/api/health') return json({ ok: true, stripe: !!env.STRIPE_SECRET_KEY });
  if (req.method === 'GET' && (r = m(/^\/api\/slug\/([a-z0-9-]+)$/))) return json({ free: await slugFree(env, r[1]) });
  if (req.method === 'GET' && (r = m(/^\/api\/bakery\/([a-z0-9-]+)$/))) return publicConfig(env, r[1], url.origin);
  if (req.method === 'GET' && (r = m(/^\/api\/logo\/([a-z0-9-]+)$/))) return logo(env, r[1]);
  if (req.method === 'POST' && p === '/api/signup') return signup(req, env);
  if (req.method === 'POST' && p === '/api/activate') return activate(req, env);
  if (req.method === 'POST' && (r = m(/^\/api\/order\/([a-z0-9-]+)$/))) return placeOrder(req, env, r[1]);
  if (req.method === 'POST' && p === '/api/login') return login(req, env);
  if (req.method === 'GET' && p === '/api/me') return me(req, env);
  if (req.method === 'PUT' && p === '/api/config') return saveConfig(req, env);
  if (req.method === 'GET' && p === '/api/orders') return listOrders(req, env, url);
  if (req.method === 'POST' && (r = m(/^\/api\/orders\/(\d+)\/printed$/))) return markPrinted(req, env, +r[1]);
  if (req.method === 'GET' && (r = m(/^\/api\/file\/(\d+)\/([a-z0-9_.-]+)$/))) return getFile(req, env, url, +r[1], r[2]);
  if (req.method === 'POST' && p === '/api/billing') return billing(req, env);
  if (req.method === 'POST' && p === '/api/pay') return payAgain(req, env);
  if (req.method === 'GET' && p === '/api/admin') return admin(req, env);
  if (req.method === 'POST' && p === '/api/setup-request') return setupRequest(req, env);
  if (req.method === 'GET' && (r = m(/^\/api\/admin\/request\/(\d+)$/))) return adminRequest(req, env, +r[1]);
  if (req.method === 'POST' && p === '/api/admin/create') return adminCreate(req, env);
  fail(404, 'Not found');
}

// ---------- helpers ----------
async function body(req) { try { return await req.json(); } catch (e) { fail(400, 'Bad request'); } }
function cleanSlug(s) { return String(s || '').toLowerCase().replace(/[^a-z0-9-]/g, '').replace(/^-+|-+$/g, '').slice(0, 40); }
async function getBakery(env, slug) { return env.DB.prepare('SELECT * FROM bakeries WHERE slug = ?').bind(slug).first(); }
async function slugFree(env, slug) {
  slug = cleanSlug(slug);
  if (slug.length < 3 || RESERVED.includes(slug)) return false;
  const b = await getBakery(env, slug);
  return !b || stalePending(b);
}
function stalePending(b) { return b.status === 'pending' && Date.now() - Date.parse(b.created_at) > 2 * 3600e3; }

const enc = new TextEncoder();
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
async function hashPw(pw, saltB64) {
  const salt = saltB64 ? Uint8Array.from(atob(saltB64.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 100000 }, key, 256);
  return { hash: b64u(bits), salt: b64u(salt) };
}
async function secret(env) {
  let row = await env.DB.prepare("SELECT v FROM settings WHERE k = 'session_secret'").first();
  if (row) return row.v;
  const v = b64u(crypto.getRandomValues(new Uint8Array(32)));
  await env.DB.prepare("INSERT OR IGNORE INTO settings (k, v) VALUES ('session_secret', ?)").bind(v).run();
  row = await env.DB.prepare("SELECT v FROM settings WHERE k = 'session_secret'").first();
  return row.v;
}
async function hmac(env, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(await secret(env)), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64u(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
}
async function makeToken(env, slug) {
  const msg = slug + '.' + (Date.now() + 30 * 864e5);
  return msg + '.' + await hmac(env, msg);
}
async function auth(req, env, url) {
  const h = req.headers.get('Authorization') || '';
  const t = h.startsWith('Bearer ') ? h.slice(7) : (url && url.searchParams.get('t')) || '';
  const parts = t.split('.');
  if (parts.length !== 3) fail(401, 'Please log in again.');
  const [slug, exp, sig] = parts;
  if (+exp < Date.now() || sig !== await hmac(env, slug + '.' + exp)) fail(401, 'Please log in again.');
  const b = await getBakery(env, slug);
  if (!b) fail(401, 'Please log in again.');
  return b;
}

// Only keep the settings the designer understands, with sane sizes.
function sanitiseConfig(c) {
  if (!c || typeof c !== 'object') fail(400, 'Missing settings');
  const s = (v, n = 200) => String(v == null ? '' : v).slice(0, n);
  const col = (v, d) => /^#[0-9a-f]{6}$/i.test(v || '') ? v : d;
  const num = (v, lo, hi, d) => { v = +v; return isFinite(v) && v >= lo && v <= hi ? v : d; };
  const colors = c.colors || {};
  const logo = s(c.logoUrl, 1200000);
  if (logo && !/^data:image\/(png|jpeg|webp);base64,/.test(logo) && !/^https:\/\//.test(logo)) fail(400, 'Logo must be an image');
  const prods = c.products || {}, prices = c.prices || {};
  const out = { round: null, square: null, rect: null, cupcake: null, cookie: null };
  const pr = { perSheet: num(prices.perSheet, 0, 999, 8) };
  for (const k of ['round', 'square']) {
    if (Array.isArray(prods[k]) && prods[k].length) {
      out[k] = prods[k].map(v => num(v, 2, 24, 0)).filter(Boolean).slice(0, 20);
      pr[k] = {}; out[k].forEach(z => pr[k][z] = num((prices[k] || {})[z], 0, 999, pr.perSheet));
    }
  }
  if (Array.isArray(prods.rect) && prods.rect.length) {
    out.rect = prods.rect.filter(Array.isArray).map(a => [num(a[0], 2, 30, 0), num(a[1], 2, 30, 0)]).filter(a => a[0] && a[1]).slice(0, 20);
    pr.rect = {}; out.rect.forEach(a => pr.rect[a[0] + 'x' + a[1]] = num((prices.rect || {})[a[0] + 'x' + a[1]], 0, 999, pr.perSheet));
  }
  for (const k of ['cupcake', 'cookie']) {
    const v = prods[k];
    if (v && Array.isArray(v.quantities) && v.quantities.length) {
      out[k] = { diameterIn: num(v.diameterIn, 0.5, 6, 2), quantities: v.quantities.map(q => num(q, 1, 500, 0)).filter(Boolean).slice(0, 20) };
      pr[k] = {}; out[k].quantities.forEach(q => pr[k][q] = num((prices[k] || {})[q], 0, 9999, pr.perSheet));
    }
  }
  const font = (v, d) => /^['"\w\s,-]{1,80}$/.test(v || '') ? v : d;
  return {
    name: s(c.name, 80) || 'Our Bakery', tagline: s(c.tagline, 120), logoUrl: logo,
    logoOnly: !!c.logoOnly && !!logo, logoBox: col(c.logoBox, ''), website: /^https?:\/\//.test(c.website || '') ? s(c.website, 300) : '',
    colors: { primary: col(colors.primary, '#7a3b1d'), accent: col(colors.accent, '#c9922a'), background: col(colors.background, '#fbf6ee'),
              surface: col(colors.surface, '#ffffff'), text: col(colors.text, '#3d1f0a'), muted: col(colors.muted, '#8a6f5a') },
    googleFonts: (Array.isArray(c.googleFonts) ? c.googleFonts : []).filter(f => /^[\w ]{2,40}$/.test(f)).slice(0, 3),
    fonts: { heading: font((c.fonts || {}).heading, "'Playfair Display',serif"), body: font((c.fonts || {}).body, "'Lato',sans-serif") },
    address: s(c.address), phone: s(c.phone, 40), hours: s(c.hours, 120), intro: s(c.intro, 300),
    shops: (Array.isArray(c.shops) ? c.shops : []).map(x => s(x, 100)).filter(Boolean).slice(0, 40), delivery: s(c.delivery, 120),
    currency: '€', leadTimeDays: num(c.leadTimeDays, 0, 60, 2), sheet: c.sheet === 'A3' ? 'A3' : 'A4',
    edgeMarginIn: 0.5, largeCakes: 'centre', maxTopperIn: c.sheet === 'A3' ? 10.5 : 7.5, cutGuides: true,
    products: out, prices: pr
  };
}

// ---------- public ----------
async function publicConfig(env, slug, origin) {
  const b = await getBakery(env, slug);
  if (!b || (b.status === 'pending' && stalePending(b) && !b.setup_fee)) return json({ error: 'not found' }, 404);
  const c = JSON.parse(b.config);
  if (c.logoUrl && c.logoUrl.startsWith('data:')) c.logoUrl = origin + '/api/logo/' + slug + '?v=' + encodeURIComponent(b.checked_at || b.live_at || '');
  c.basket = { mode: 'live', orderUrl: '/api/order/' + slug };
  c.slug = slug;
  c.status = b.status;    // 'active', or 'paused' when the subscription lapsed
  return new Response(JSON.stringify(c), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' } });
}
async function logo(env, slug) {
  const b = await getBakery(env, slug);
  if (!b) fail(404, 'Not found');
  const u = JSON.parse(b.config).logoUrl || '';
  const mm = u.match(/^data:(image\/[a-z]+);base64,(.*)$/);
  if (!mm) fail(404, 'Not found');
  const bin = Uint8Array.from(atob(mm[2]), c => c.charCodeAt(0));
  return new Response(bin, { headers: { 'Content-Type': mm[1], 'Cache-Control': 'public, max-age=86400' } });
}

async function signup(req, env) {
  const d = await body(req);
  const slug = cleanSlug(d.slug);
  const email = String(d.email || '').trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) fail(400, 'Please enter a valid email.');
  if (String(d.password || '').length < 8) fail(400, 'Your password needs at least 8 characters.');
  if (!await slugFree(env, slug)) {
    const b = await getBakery(env, slug);
    if (!(b && b.status === 'pending' && b.email === email)) fail(409, 'That link is taken. Please choose another.');
  }
  const config = sanitiseConfig(d.config);
  const pw = await hashPw(String(d.password));
  await env.DB.prepare(`INSERT INTO bakeries (slug, email, pw_hash, pw_salt, config, status, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)
    ON CONFLICT(slug) DO UPDATE SET email = excluded.email, pw_hash = excluded.pw_hash, pw_salt = excluded.pw_salt, config = excluded.config, created_at = excluded.created_at`)
    .bind(slug, email, pw.hash, pw.salt, JSON.stringify(config), now()).run();
  const token = await makeToken(env, slug);
  if (!env.STRIPE_SECRET_KEY) {   // test mode: no payment set up yet
    await env.DB.prepare("UPDATE bakeries SET status = 'active', live_at = ? WHERE slug = ?").bind(now(), slug).run();
    return json({ checkoutUrl: env.SITE + '/staff/?welcome=1', token, slug, test: true });
  }
  const session = await checkoutSession(env, slug, email, null);
  return json({ checkoutUrl: session.url, token, slug });
}
async function checkoutSession(env, slug, email, customer, setupFee) {
  const f = {
    mode: 'subscription', client_reference_id: slug,
    'line_items[0][quantity]': '1',
    'line_items[0][price_data][currency]': 'eur',
    'line_items[0][price_data][unit_amount]': String(env.PRICE_CENTS || 5000),
    'line_items[0][price_data][recurring][interval]': 'month',
    'line_items[0][price_data][product_data][name]': 'Toppers Designer · monthly subscription',
    'metadata[slug]': slug, 'subscription_data[metadata][slug]': slug,
    success_url: env.SITE + '/staff/?welcome=1&session_id={CHECKOUT_SESSION_ID}',
    cancel_url: env.SITE + '/staff/?cancelled=1'
  };
  if (customer) f.customer = customer; else f.customer_email = email;
  if (setupFee) {   // done-for-you set-up: one-off fee on the first payment
    f['line_items[1][quantity]'] = '1';
    f['line_items[1][price_data][currency]'] = 'eur';
    f['line_items[1][price_data][unit_amount]'] = String(env.SETUP_FEE_CENTS || 25000);
    f['line_items[1][price_data][product_data][name]'] = 'Toppers Designer · set-up done for you (one-off)';
  }
  return stripe(env, 'POST', '/v1/checkout/sessions', f);
}
async function stripe(env, method, path, form) {
  const res = await fetch('https://api.stripe.com' + path, {
    method, headers: { Authorization: 'Bearer ' + env.STRIPE_SECRET_KEY, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: form ? new URLSearchParams(form).toString() : undefined
  });
  const j = await res.json();
  if (!res.ok) { console.error('stripe', path, JSON.stringify(j)); fail(502, 'Card payments are not available right now. Please try again shortly.'); }
  return j;
}
// After Stripe Checkout: confirm the payment and switch the bakery on.
async function activate(req, env) {
  const d = await body(req);
  if (!env.STRIPE_SECRET_KEY) return json({ ok: true });
  const s = await stripe(env, 'GET', '/v1/checkout/sessions/' + encodeURIComponent(String(d.session_id || '').slice(0, 200)));
  const slug = s.client_reference_id;
  if (!slug || s.status !== 'complete') fail(400, 'Payment not completed');
  await env.DB.prepare("UPDATE bakeries SET status = 'active', stripe_customer = ?, stripe_sub = ?, live_at = COALESCE(live_at, ?), checked_at = ? WHERE slug = ?")
    .bind(s.customer, s.subscription, now(), now(), slug).run();
  return json({ ok: true, slug, token: await makeToken(env, slug) });
}
// Daily: pause bakeries whose subscription stopped, switch back on when paid again.
async function checkSubscriptions(env) {
  if (!env.STRIPE_SECRET_KEY) return;
  const { results } = await env.DB.prepare("SELECT slug, stripe_sub, status FROM bakeries WHERE stripe_sub IS NOT NULL").all();
  for (const b of results) {
    try {
      const sub = await stripe(env, 'GET', '/v1/subscriptions/' + b.stripe_sub);
      const st = ['active', 'trialing'].includes(sub.status) ? 'active' : sub.status === 'past_due' ? b.status : 'paused';
      await env.DB.prepare('UPDATE bakeries SET status = ?, checked_at = ? WHERE slug = ?').bind(st, now(), b.slug).run();
    } catch (e) { console.error('check', b.slug, e); }
  }
}

// ---------- customer orders ----------
async function placeOrder(req, env, slug) {
  const b = await getBakery(env, slug);
  if (!b || b.status !== 'active') fail(404, 'This bakery is not taking online topper orders right now.');
  const fd = await req.formData();
  let o; try { o = JSON.parse(fd.get('order')); } catch (e) { fail(400, 'Bad order'); }
  const email = String(o.email || '').trim();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) fail(400, 'Please enter your email address.');
  const items = (Array.isArray(o.items) ? o.items : []).slice(0, 20);
  if (!items.length) fail(400, 'Your basket is empty.');
  const s = (v, n = 300) => String(v == null ? '' : v).slice(0, n);
  const clean = items.map(it => ({ ref: s(it.ref, 40), cake: s(it.cake), topper: s(it.topper), sheets: s(it.sheets, 40), topText: s(it.topText), bottomText: s(it.bottomText),
    notes: s(it.notes, 1000), price: Math.max(0, +it.price || 0), shop: s(it.shop, 120), photo: !!it.photo, files: [], printed: null }));
  const total = clean.reduce((a, it) => a + it.price, 0);
  const customer = { email, name: s(o.name, 100), phone: s(o.phone, 40), shop: s(o.shop, 120), date: s(o.date, 10), addr: s(o.addr, 400) };
  const row = await env.DB.prepare(`INSERT INTO orders (slug, no, created_at, customer, items, total)
      VALUES (?, (SELECT COALESCE(MAX(no), 1000) + 1 FROM orders WHERE slug = ?), ?, ?, '[]', ?) RETURNING id, no`)
    .bind(slug, slug, now(), JSON.stringify(customer), total).first();
  const kinds = { pdf: 'application/pdf', thumb: 'image/jpeg', print: 'image/jpeg', photo: null };
  for (let i = 0; i < clean.length; i++) {
    for (const k of Object.keys(kinds)) {
      const f = fd.get(k + '_' + i);
      if (!f || typeof f === 'string') continue;
      if (f.size > MAX_FILE) fail(413, 'That photo is too big. Please use one under 20 MB.');
      const type = kinds[k] || (/^image\//.test(f.type) ? f.type : 'application/octet-stream');
      const name = k + '_' + i;
      await env.FILES.put('o/' + row.id + '/' + name, await f.arrayBuffer(), { expirationTtl: ORDER_FILE_DAYS * 86400, metadata: { type } });
      clean[i].files.push(k);
    }
  }
  await env.DB.prepare('UPDATE orders SET items = ? WHERE id = ?').bind(JSON.stringify(clean), row.id).run();
  return json({ ok: true, no: row.no });
}

// ---------- staff ----------
async function login(req, env) {
  const d = await body(req);
  const email = String(d.email || '').trim().toLowerCase();
  let b = d.slug ? await getBakery(env, cleanSlug(d.slug)) : await env.DB.prepare("SELECT * FROM bakeries WHERE email = ? AND status != 'pending' ORDER BY created_at DESC LIMIT 1").bind(email).first();
  if (!b || b.email !== email) fail(401, 'Email or password not right.');
  const pw = await hashPw(String(d.password || ''), b.pw_salt);
  if (pw.hash !== b.pw_hash) fail(401, 'Email or password not right.');
  return json({ token: await makeToken(env, b.slug), slug: b.slug });
}
async function me(req, env) {
  const b = await auth(req, env);
  return json({ slug: b.slug, email: b.email, status: b.status, config: JSON.parse(b.config), paid: !!b.stripe_sub, stripe: !!env.STRIPE_SECRET_KEY, setupFee: !!b.setup_fee });
}
async function saveConfig(req, env) {
  const b = await auth(req, env);
  const d = await body(req);
  const config = sanitiseConfig(d.config);
  await env.DB.prepare('UPDATE bakeries SET config = ?, checked_at = ? WHERE slug = ?').bind(JSON.stringify(config), now(), b.slug).run();
  if (d.password) {
    if (String(d.password).length < 8) fail(400, 'Your password needs at least 8 characters.');
    const pw = await hashPw(String(d.password));
    await env.DB.prepare('UPDATE bakeries SET pw_hash = ?, pw_salt = ? WHERE slug = ?').bind(pw.hash, pw.salt, b.slug).run();
  }
  return json({ ok: true });
}
async function listOrders(req, env, url) {
  const b = await auth(req, env, url);
  const { results } = await env.DB.prepare('SELECT id, no, created_at, customer, items, total FROM orders WHERE slug = ? ORDER BY id DESC LIMIT 200').bind(b.slug).all();
  return json({ orders: results.map(r => ({ id: r.id, no: r.no, created: r.created_at, total: r.total, customer: JSON.parse(r.customer), items: JSON.parse(r.items) })) });
}
async function markPrinted(req, env, id) {
  const b = await auth(req, env);
  const d = await body(req);
  const o = await env.DB.prepare('SELECT items FROM orders WHERE id = ? AND slug = ?').bind(id, b.slug).first();
  if (!o) fail(404, 'Order not found');
  const items = JSON.parse(o.items);
  const i = +d.item;
  if (!items[i]) fail(404, 'Item not found');
  items[i].printed = d.printed ? now() : null;
  await env.DB.prepare('UPDATE orders SET items = ? WHERE id = ?').bind(JSON.stringify(items), id).run();
  return json({ ok: true, printed: items[i].printed });
}
async function getFile(req, env, url, id, name) {
  const b = await auth(req, env, url);
  const o = await env.DB.prepare('SELECT no FROM orders WHERE id = ? AND slug = ?').bind(id, b.slug).first();
  if (!o) fail(404, 'Not found');
  const f = await env.FILES.getWithMetadata('o/' + id + '/' + name, { type: 'arrayBuffer' });
  if (!f.value) fail(404, 'This file has expired.');
  const h = { 'Content-Type': (f.metadata && f.metadata.type) || 'application/octet-stream', 'Cache-Control': 'private, max-age=3600' };
  const dl = url.searchParams.get('dl');
  if (dl) h['Content-Disposition'] = 'attachment; filename="' + dl.replace(/[^\w.-]/g, '_') + '"';
  return new Response(f.value, { headers: h });
}
async function billing(req, env) {
  const b = await auth(req, env);
  if (!env.STRIPE_SECRET_KEY || !b.stripe_customer) fail(400, 'No card subscription on this account yet.');
  let conf = await stripe(env, 'GET', '/v1/billing_portal/configurations?limit=1&active=true');
  let id = conf.data && conf.data[0] && conf.data[0].id;
  if (!id) {
    const c = await stripe(env, 'POST', '/v1/billing_portal/configurations', {
      'features[payment_method_update][enabled]': 'true', 'features[invoice_history][enabled]': 'true',
      'features[subscription_cancel][enabled]': 'true', 'features[subscription_cancel][mode]': 'at_period_end',
      'features[customer_update][enabled]': 'true', 'features[customer_update][allowed_updates][0]': 'email', 'features[customer_update][allowed_updates][1]': 'address',
      'business_profile[headline]': 'Toppers Designer subscription'
    });
    id = c.id;
  }
  const s = await stripe(env, 'POST', '/v1/billing_portal/sessions', { customer: b.stripe_customer, configuration: id, return_url: env.SITE + '/staff/' });
  return json({ url: s.url });
}
// Paused or never finished paying: start a new checkout.
async function payAgain(req, env) {
  const b = await auth(req, env);
  if (!env.STRIPE_SECRET_KEY) fail(400, 'Card payments are not switched on yet.');
  const s = await checkoutSession(env, b.slug, b.email, b.stripe_customer, !!b.setup_fee && !b.stripe_sub);
  return json({ url: s.url });
}

// ---------- admin (Paul) ----------
async function admin(req, env) {
  isAdmin(req, env);
  const { results } = await env.DB.prepare(`SELECT b.slug, b.email, b.status, b.created_at, b.live_at, b.stripe_customer, json_extract(b.config, '$.name') AS name,
      (SELECT COUNT(*) FROM orders o WHERE o.slug = b.slug) AS orders, (SELECT MAX(created_at) FROM orders o WHERE o.slug = b.slug) AS last_order
      FROM bakeries b ORDER BY b.created_at DESC`).all();
  const reqs = await env.DB.prepare("SELECT id, created_at, status, slug, json_extract(data, '$.name') AS name, json_extract(data, '$.contact') AS contact, json_extract(data, '$.email') AS email, json_extract(data, '$.phone') AS phone FROM setup_requests ORDER BY id DESC LIMIT 200").all();
  return json({ bakeries: results, requests: reqs.results, stripe: !!env.STRIPE_SECRET_KEY });
}
function isAdmin(req, env) { const pw = req.headers.get('X-Admin') || ''; if (!env.ADMIN_PASSWORD || pw !== env.ADMIN_PASSWORD) fail(401, 'Wrong password'); }

// ---------- done-for-you set-up ----------
// A bakery fills in a short form; Paul sets the page up from it in the admin page.
async function setupRequest(req, env) {
  const d = await body(req);
  const s = (v, n = 300) => String(v == null ? '' : v).slice(0, n);
  const email = s(d.email, 120).trim();
  if (!s(d.name).trim()) fail(400, 'Please enter your bakery name.');
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) fail(400, 'Please enter a valid email.');
  const logo = s(d.logo, 1200000);
  if (logo && !/^data:image\/(png|jpeg|webp);base64,/.test(logo)) fail(400, 'Logo must be an image');
  const data = { name: s(d.name, 80), contact: s(d.contact, 80), email, phone: s(d.phone, 40), website: s(d.website, 300), address: s(d.address),
    colours: s(d.colours, 500), products: s(d.products, 3000), shops: s(d.shops, 2000), notes: s(d.notes, 3000), logo };
  const r = await env.DB.prepare('INSERT INTO setup_requests (created_at, data) VALUES (?, ?) RETURNING id').bind(now(), JSON.stringify(data)).first();
  return json({ ok: true, id: r.id });
}
async function adminRequest(req, env, id) {
  isAdmin(req, env);
  const r = await env.DB.prepare('SELECT * FROM setup_requests WHERE id = ?').bind(id).first();
  if (!r) fail(404, 'Not found');
  return json({ id: r.id, created_at: r.created_at, status: r.status, slug: r.slug, data: JSON.parse(r.data) });
}
// Paul creates the bakery's page; the bakery logs in, checks it and pays (set-up fee + first month) to go live.
async function adminCreate(req, env) {
  isAdmin(req, env);
  const d = await body(req);
  const slug = cleanSlug(d.slug);
  const email = String(d.email || '').trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) fail(400, 'Please enter a valid email.');
  if (String(d.password || '').length < 8) fail(400, 'The password needs at least 8 characters.');
  if (!await slugFree(env, slug)) fail(409, 'That link is taken. Please choose another.');
  const config = sanitiseConfig(d.config);
  const pw = await hashPw(String(d.password));
  await env.DB.prepare(`INSERT INTO bakeries (slug, email, pw_hash, pw_salt, config, status, created_at, setup_fee) VALUES (?, ?, ?, ?, ?, 'pending', ?, 1)
    ON CONFLICT(slug) DO UPDATE SET email = excluded.email, pw_hash = excluded.pw_hash, pw_salt = excluded.pw_salt, config = excluded.config, created_at = excluded.created_at, setup_fee = 1`)
    .bind(slug, email, pw.hash, pw.salt, JSON.stringify(config), now()).run();
  if (d.requestId) await env.DB.prepare("UPDATE setup_requests SET status = 'done', slug = ? WHERE id = ?").bind(slug, +d.requestId).run();
  if (!env.STRIPE_SECRET_KEY) await env.DB.prepare("UPDATE bakeries SET status = 'active', live_at = ? WHERE slug = ?").bind(now(), slug).run();
  return json({ ok: true, slug });
}
