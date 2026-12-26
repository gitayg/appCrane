/* AppCrane app analytics. Add to every page of an app AppCrane hosts:
 *
 *   <script defer src="/__appcrane/analytics.js"></script>
 *
 * Reports to /__appcrane/analytics on this host only: each page view (path
 * without query or hash, the referring site's host, phone / tablet / desktop)
 * and, once per page load, LCP, INP, CLS, FCP and TTFB as measured by this
 * browser. No cookie and no identifier. The one thing it keeps here is the
 * date of the last counted visit, in localStorage, so a browser counts as one
 * visitor per day. Never throws into the page.
 */
(function () {
  'use strict';
  try {
    if (window.__appcraneAnalytics) return;
    window.__appcraneAnalytics = true;

    var SHARED = '__SHARED_HOST__'; // true on the platform host, where apps live under /<slug>
    var URL_ = '/__appcrane/analytics';
    var doc = document, perf = window.performance;

    var device = (function () {
      var touch = window.matchMedia && matchMedia('(pointer: coarse)').matches;
      if (!touch) return 'desktop';
      return Math.min(screen.width, screen.height) < 600 ? 'mobile' : 'tablet';
    })();

    function send(data) {
      try {
        data.v = 1;
        data.d = device;
        var body = JSON.stringify(data);
        if (navigator.sendBeacon && navigator.sendBeacon(URL_, body)) return;
        if (window.fetch) fetch(URL_, { method: 'POST', body: body, keepalive: true, credentials: 'same-origin' }).catch(function () {});
      } catch (e) { /* analytics never breaks the page */ }
    }

    var pagePath = function () { return location.pathname.slice(0, 512); };

    // ── page views ──────────────────────────────────────────────────────────
    function firstToday() {
      try {
        var key = 'appcrane-analytics-day' + (SHARED ? ':' + location.pathname.split('/')[1].toLowerCase() : '');
        var today = new Date().toISOString().slice(0, 10);
        if (localStorage.getItem(key) === today) return false;
        localStorage.setItem(key, today);
        return localStorage.getItem(key) === today;
      } catch (e) { return false; }
    }

    function nav() { return (perf && perf.getEntriesByType && perf.getEntriesByType('navigation')[0]) || null; }

    // The site that brought the visitor: its host, '' for none, undefined for
    // a move inside this host, a reload or going back.
    function referrer() {
      var n = nav();
      if (n && (n.type === 'reload' || n.type === 'back_forward')) return undefined;
      if (!doc.referrer) return '';
      try {
        var u = new URL(doc.referrer);
        return u.host === location.host ? undefined : u.hostname;
      } catch (e) { return ''; }
    }

    var last = null;
    function view(ref) {
      last = location.pathname;
      send({ t: 'view', p: pagePath(), r: ref, n: firstToday() ? 1 : 0 });
    }
    function moved() { try { if (location.pathname !== last) view(undefined); } catch (e) { /* ignore */ } }

    ['pushState', 'replaceState'].forEach(function (name) {
      var original = history[name];
      if (typeof original !== 'function') return;
      history[name] = function () {
        var out = original.apply(this, arguments);
        moved();
        return out;
      };
    });

    // ── page speed ──────────────────────────────────────────────────────────
    function vitals() {
      var PO = window.PerformanceObserver;
      if (!PO || !perf || !perf.now) return;
      var types = PO.supportedEntryTypes || [];
      var landing = pagePath(), m = {}, observers = [], sent = false;
      var n = nav();
      var start = (n && n.activationStart) || 0;
      // A page that was in the background while loading measures the wait, not the page.
      var hiddenAt = doc.visibilityState === 'hidden' ? 0 : Infinity;
      if (types.indexOf('visibility-state') !== -1) {
        perf.getEntriesByType('visibility-state').forEach(function (e) {
          if (e.name === 'hidden' && e.startTime >= start) hiddenAt = Math.min(hiddenAt, e.startTime);
        });
      }

      function watch(type, options, handle) {
        if (types.indexOf(type) === -1) return;
        try {
          var each = function (list) { list.forEach(handle); };
          var o = new PO(function (l) { try { each(l.getEntries()); } catch (e) { /* ignore */ } });
          options.type = type;
          options.buffered = true;
          o.observe(options);
          observers.push(function () { each(o.takeRecords()); });
        } catch (e) { /* not supported here */ }
      }

      if (n && n.responseStart > 0 && n.responseStart <= perf.now()) m.TTFB = Math.max(0, n.responseStart - start);
      watch('paint', {}, function (e) {
        if (e.name === 'first-contentful-paint' && e.startTime < hiddenAt) m.FCP = Math.max(0, e.startTime - start);
      });
      watch('largest-contentful-paint', {}, function (e) {
        if (e.startTime < hiddenAt) m.LCP = Math.max(0, e.startTime - start);
      });

      // CLS: the worst burst of unexpected shifts (at most 1 s apart, 5 s long).
      var burst = 0, burstStart = 0, burstLast = 0;
      if (types.indexOf('layout-shift') !== -1) m.CLS = 0;
      watch('layout-shift', {}, function (e) {
        if (e.hadRecentInput) return;
        if (burst && e.startTime - burstLast < 1000 && e.startTime - burstStart < 5000) burst += e.value;
        else { burst = e.value; burstStart = e.startTime; }
        burstLast = e.startTime;
        if (burst > m.CLS) m.CLS = burst;
      });

      // INP: the slowest interaction, ignoring one outlier per 50.
      var slow = [], seen = {}, count = 0;
      function interaction(e) {
        if (!e.interactionId) return;
        if (!seen[e.interactionId]) { seen[e.interactionId] = 1; count++; }
        var known = null;
        slow.forEach(function (s) { if (s.id === e.interactionId) known = s; });
        if (known) known.d = Math.max(known.d, e.duration);
        else slow.push({ id: e.interactionId, d: e.duration });
        slow.sort(function (a, b) { return b.d - a.d; });
        slow.length = Math.min(slow.length, 10);
      }
      if ('interactionId' in (window.PerformanceEventTiming || { prototype: {} }).prototype) {
        watch('first-input', {}, interaction);
        watch('event', { durationThreshold: 40 }, interaction);
      }

      // Once, when the page is first left: the last moment a phone promises.
      function report() {
        if (sent) return;
        sent = true;
        observers.forEach(function (take) { try { take(); } catch (e) { /* ignore */ } });
        if (slow.length) m.INP = slow[Math.min(slow.length - 1, Math.floor((perf.interactionCount || count) / 50))].d;
        if (m.FCP === undefined) delete m.CLS; // never painted
        for (var k in m) return send({ t: 'vitals', p: landing, m: m });
      }
      addEventListener('visibilitychange', function () { if (doc.visibilityState === 'hidden') report(); }, true);
      addEventListener('pagehide', report, true);
    }

    function begin() {
      view(referrer());
      addEventListener('popstate', moved);
      addEventListener('pageshow', function (e) { if (e.persisted) view(undefined); });
      vitals();
    }
    // A page the browser loads ahead counts only when the visitor opens it.
    if (doc.prerendering) doc.addEventListener('prerenderingchange', begin, { once: true });
    else begin();
  } catch (e) { /* analytics never breaks the page */ }
})();
