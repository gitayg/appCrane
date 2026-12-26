import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import vm from 'vm';

// server/assets/analytics.js in a fake page: what it sends for a load, a
// client-side navigation, a returning visitor and page speed, and that it stays
// quiet where the browser lacks something. What real Chromium measures was
// checked by hand; there is no browser in this suite.

const SRC = readFileSync(new URL('../server/assets/analytics.js', import.meta.url), 'utf8');

function boot({ url = 'https://crane.test/shop/cart?token=SECRET#frag', referrer = 'https://news.test/a?q=1', nav = 'navigate', shared = true, store = {}, entries = {}, touch = false, width = 1200, lacks = [] } = {}) {
  const sent = [], listeners = {};
  const location = new URL(url);
  const on = (n, f) => { (listeners[n] ||= []).push(f); };
  const go = (u) => { location.href = new URL(u, location.href).href; };
  class PO {
    static supportedEntryTypes = Object.keys(entries);
    observe({ type }) { this.type = type; }
    takeRecords() { return entries[this.type] || []; }
  }
  const win = {
    location, URL, Date, JSON, Math, Infinity,
    document: { referrer, visibilityState: 'visible', addEventListener: on },
    navigator: { sendBeacon: (u, b) => { sent.push([u, JSON.parse(b)]); return true; } },
    history: { pushState: (_s, _t, u) => { if (u) go(u); return 'kept'; }, replaceState: (_s, _t, u) => { if (u) go(u); } },
    screen: { width, height: width * 2 },
    matchMedia: () => ({ matches: touch }),
    localStorage: { getItem: (k) => store[k] ?? null, setItem: (k, v) => { store[k] = String(v); } },
    performance: { now: () => 5000, getEntriesByType: (t) => (t === 'navigation' ? [{ type: nav, responseStart: 120, activationStart: 0 }] : entries[t] || []) },
    PerformanceObserver: PO,
    PerformanceEventTiming: class { get interactionId() { return 0; } },
    addEventListener: on,
  };
  for (const k of lacks) Object.defineProperty(win, k, { get() { throw new Error(`${k} blocked`); } });
  win.window = win;
  vm.runInNewContext(SRC.replace("'__SHARED_HOST__'", String(shared)), win);
  const fire = (n, e = {}) => (listeners[n] || []).forEach((f) => f(e));
  return { win, sent: () => JSON.parse(JSON.stringify(sent.map((s) => s[1]))), urls: sent, fire, store };
}

test('a load reports path only, the referring host only, and nothing from the query or hash', () => {
  const p = boot();
  assert.deepEqual(p.sent(), [{ t: 'view', p: '/shop/cart', r: 'news.test', n: 1, v: 1, d: 'desktop' }]);
  assert.equal(p.urls[0][0], '/__appcrane/analytics');
  assert.deepEqual(Object.keys(p.store), ['appcrane-analytics-day:shop']);
  assert.match(p.store['appcrane-analytics-day:shop'], /^\d{4}-\d{2}-\d{2}$/, 'only a date is kept');
});

test('referrer: none, own host, reload and going back', () => {
  assert.equal(boot({ referrer: '' }).sent()[0].r, '');
  assert.equal('r' in boot({ referrer: 'https://crane.test/shop/' }).sent()[0], false);
  assert.equal('r' in boot({ nav: 'reload' }).sent()[0], false);
  assert.equal('r' in boot({ nav: 'back_forward' }).sent()[0], false);
});

test('client-side navigation is a view when the path changes; query, hash and the framework\'s own replaceState are not', () => {
  const p = boot();
  p.win.history.replaceState({}, '', '/shop/cart?token=SECRET');
  p.win.history.pushState({}, '', '?page=2');
  p.win.history.pushState({}, '', '#x');
  assert.equal(p.sent().length, 1);
  assert.equal(p.win.history.pushState({}, '', '/shop/pay?card=1'), 'kept', 'the page gets the original result');
  p.fire('popstate');
  p.win.location.href = 'https://crane.test/shop/cart';
  p.fire('popstate');
  assert.deepEqual(p.sent().slice(1), [{ t: 'view', p: '/shop/pay', n: 0, v: 1, d: 'desktop' }, { t: 'view', p: '/shop/cart', n: 0, v: 1, d: 'desktop' }]);
});

test('one visitor per browser, app and day', () => {
  const store = {};
  assert.equal(boot({ store }).sent()[0].n, 1);
  assert.equal(boot({ store }).sent()[0].n, 0);
  assert.equal(boot({ store, url: 'https://crane.test/other/' }).sent()[0].n, 1, 'another app on the shared host');
  store['appcrane-analytics-day:shop'] = '2020-01-01';
  assert.equal(boot({ store }).sent()[0].n, 1, 'another day');
  const own = {};
  boot({ store: own, shared: false, url: 'https://a.test/x' });
  assert.equal(boot({ store: own, shared: false, url: 'https://a.test/y' }).sent()[0].n, 0, 'own host: pages share one marker');
});

test('page speed is sent once, when the page is first left, for the page that was loaded', () => {
  const entries = {
    paint: [{ name: 'first-paint', startTime: 1 }, { name: 'first-contentful-paint', startTime: 800 }],
    'largest-contentful-paint': [{ startTime: 900 }, { startTime: 1500 }],
    'layout-shift': [{ startTime: 100, value: 0.05 }, { startTime: 600, value: 0.04 }, { startTime: 700, value: 0.9, hadRecentInput: true }, { startTime: 3000, value: 0.03 }],
    event: [{ interactionId: 1, duration: 90 }, { interactionId: 1, duration: 240 }, { interactionId: 2, duration: 60 }, { duration: 999 }],
  };
  const p = boot({ entries, touch: true, width: 390 });
  p.win.history.pushState({}, '', '/shop/pay');
  p.win.document.visibilityState = 'hidden';
  p.fire('visibilitychange'); p.fire('pagehide');
  const v = p.sent().filter((b) => b.t === 'vitals');
  assert.equal(v.length, 1);
  assert.equal(v[0].p, '/shop/cart');
  assert.equal(v[0].d, 'mobile');
  assert.ok(Math.abs(v[0].m.CLS - 0.09) < 1e-9, String(v[0].m.CLS));
  delete v[0].m.CLS;
  assert.deepEqual(v[0].m, { TTFB: 120, FCP: 800, LCP: 1500, INP: 240 });
});

test('blocked storage or missing APIs never throw into the page', () => {
  assert.equal(boot({ lacks: ['localStorage'] }).sent()[0].n, 0);
  for (const k of ['PerformanceObserver', 'performance', 'matchMedia', 'navigator', 'history']) assert.doesNotThrow(() => boot({ lacks: [k] }), k);
});

test('two copies of the tag count once', () => {
  const p = boot();
  vm.runInNewContext(SRC, p.win);
  assert.equal(p.sent().length, 1);
});
