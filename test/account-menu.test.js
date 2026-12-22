import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// The account button and Your account (v2.188.0).
//
// Before it, the caller's own settings (password, two-factor, sessions, alert
// mail, API key, Claude token) were the Account tab of Settings, and the
// Settings sidebar entry is shown only to app owners and platform admins: a
// plain user had no link to their own password form. Now an account button
// sits at the bottom of the side nav (in the top bar on phones), its menu links
// /account, and the cards live there once.
//
// tsc cannot see any of this: a card rendered on both pages, a route the
// server does not serve, or a menu that lost its keyboard handling all build.

const SRC = fileURLToPath(new URL('../studio-web/src/', import.meta.url));
const web = (p) => readFileSync(join(SRC, p), 'utf8');
const srv = (p) => readFileSync(new URL(`../server/${p}`, import.meta.url), 'utf8');

const layout = web('components/Layout.tsx');
const menu = web('components/account/AccountMenu.tsx');
const account = web('pages/Account.tsx');
const settings = web('pages/Settings.tsx');
const adminApp = web('AdminApp.tsx');
const css = web('admin.css');

const PERSONAL_CARDS = ['ChangePasswordCard', 'TwoFactorCard', 'MySessionsCard', 'MyAlertsCard', 'ClaudeTokenCard', 'ApiKeyCard'];

test('the Layout renders the account menu twice: side nav and phone top bar', () => {
  assert.match(layout, /import \{ AccountMenu, type AccountUser \} from '\.\/account\/AccountMenu'/);
  assert.equal((layout.match(/<AccountMenu /g) || []).length, 2, 'one in .mobile-topbar, one in .sidebar-account');
  assert.match(layout, /<div className="mobile-topbar-actions">\s*<AccountMenu user=\{account\} theme=\{theme\} onToggleTheme=\{toggleTheme\} onSignOut=\{signOut\} viewAs=\{viewAs\} \/>/);
  assert.match(layout, /<div className="sidebar-account">\s*<AccountMenu user=\{account\} [^>]*viewAs=\{viewAs\} inSidebar onOpenChange=\{onAccountOpenChange\} \/>\s*<\/div>\s*<\/aside>/);
  // Exactly one of the two shows at a time.
  assert.match(css, /\.mobile-topbar \{ display: flex; \}\s*\.sidebar-account \{ display: none; \}/);
  // The desktop bar over the page is gone, and the app tabs overlay takes its space.
  assert.doesNotMatch(layout + css, /content-topbar/);
  assert.match(css, /\.persistent-app-tabs \{[^}]*position: fixed; top: 0;/);
});

test('the side nav stays open while its account menu, portalled out of it, is open', () => {
  assert.match(layout, /if \(pinned \|\| accountOpen\.current\) return/, 'pointer leaves');
  assert.match(layout, /if \(pinned \|\| pointerInside\.current \|\| accountOpen\.current\) return/, 'focus moves to the menu');
  assert.match(layout, /if \(accountOpen\.current\) return\s*if \(sidebarRef\.current/, 'a press inside the menu');
  assert.match(menu, /inSidebar\) setPos\(\{ bottom: /, 'the menu opens upwards');
});

test('the sidebar footer no longer duplicates the menu', () => {
  assert.doesNotMatch(layout, /<ViewAsControl/, 'View as... lives in the account menu');
  assert.doesNotMatch(layout, /className="sidebar-signout"/, 'Sign out lives in the account menu');
  assert.doesNotMatch(layout, /className="theme-btn" onClick=\{toggleTheme\}/, 'the theme switch lives in the account menu');
  assert.doesNotMatch(layout, /sidebar-user"/, 'name, e-mail and role are shown in the menu');
});

test('the menu shows who you are and offers Your account, View as, theme and Sign out', () => {
  assert.match(menu, /\{user\.name\}/);
  assert.match(menu, /\{user\.email\}/);
  assert.match(menu, /humanRole\(user\?\.role\)/);
  assert.match(menu, /navigate\('\/account'\)[^\n]*\}\}>\s*Your account/);
  assert.match(menu, /\{canViewAs && \(/, 'View as... only when the server offers it');
  assert.match(menu, /onClick=\{pick\(onToggleTheme\)\}/);
  assert.match(menu, /onClick=\{pick\(onSignOut\)\}>\s*Sign out/);
  // The user's icon when they have one, initials otherwise (and when it fails to load).
  assert.match(menu, /user\?\.avatar_url && !broken/);
  assert.match(menu, /onError=\{\(\) => setBroken\(true\)\}/);
  assert.match(menu, /referrerPolicy="no-referrer"/);
});

test('the menu is a keyboard-accessible menu button', () => {
  assert.match(menu, /aria-haspopup="menu"/);
  assert.match(menu, /aria-expanded=\{open\}/);
  assert.match(menu, /aria-controls=\{menuId\}/);
  assert.match(menu, /role="menu"/);
  const items = menu.match(/role="menuitem" tabIndex=\{-1\}/g) || [];
  assert.equal(items.length, 4, 'Your account, View as, theme, Sign out');
  for (const key of ['ArrowDown', 'ArrowUp', 'Home', 'End', 'Escape', 'Tab']) {
    assert.match(menu, new RegExp(`case '${key}':`), `menu does not handle ${key}`);
  }
  // Escape puts focus back on the button; an outside press closes.
  assert.match(menu, /case 'Escape': e\.preventDefault\(\); e\.stopPropagation\(\); close\(\); break/);
  assert.match(menu, /const close = \(refocus = true\) => \{\s*setOpen\(false\)\s*if \(refocus\) btnRef\.current\?\.focus\(\)/);
  assert.match(menu, /document\.addEventListener\('pointerdown', onDown\)/);
  // Phones: 44px targets, and the menu never wider than the screen.
  assert.match(css, /\.account-dropdown, \.account-viewas \{[^}]*max-width: calc\(100vw - 16px\)/);
  assert.match(web('responsive.css'), /\.account-menu button\.account-btn \{ min-width: 44px; min-height: 44px; \}/);
});

test('/account is a route for every role, served on a direct load, and reserved as a slug', () => {
  assert.match(adminApp, /<Route path="\/account"\s+element=\{<Layout><Account \/><\/Layout>\} \/>/);
  assert.match(adminApp, /if \(hash === 'account'\) return <Navigate to="\/account" replace \/>/);
  assert.doesNotMatch(adminApp, /\{ id: 'account',/, 'the Settings sub-nav entry is gone');
  assert.match(srv('index.js'), /app\.get\('\/account', \(req, res\) => sendHtml\(res, adminSpa\)\);/);
  assert.match(srv('utils/slugPolicy.js'), /'account',\n\];/);
});

test('every personal card is rendered on Your account and nowhere in Settings', () => {
  for (const c of PERSONAL_CARDS) {
    assert.equal((account.match(new RegExp(`<${c} />`, 'g')) || []).length, 1, `${c} is not on Your account exactly once`);
    assert.doesNotMatch(settings, new RegExp(`\\b${c}\\b`), `${c} is still in Settings`);
  }
  assert.doesNotMatch(settings, /AccountTab/);
  assert.doesNotMatch(settings, /'account'/, "Settings must not accept an 'account' tab any more");
});

test('Your account shows the profile without inventing a self-edit route', () => {
  assert.match(account, /adminApi\.get<\{ user: MeUser \}>\('\/api\/auth\/me'\)/);
  assert.doesNotMatch(account, /adminApi\.(put|post|patch)\(/, 'no route lets a person change their own name or e-mail');
  assert.match(account, /serverDate\(user\.created_at\)/);
});

test('/api/auth/me returns the avatar only as an https address', () => {
  const auth = srv('routes/auth.js');
  assert.match(auth, /avatar_url: httpsUrlOrNull\(dir\.avatar_url\)/);
  assert.match(auth, /new URL\(v\)\.protocol === 'https:' \? v : null/);
});

test('links that used to point at Settings > Account point at /account', () => {
  assert.match(srv('services/apiKeyExpiry.js'), /user: \{ text: 'Your account', path: '\/account' \}/);
  assert.match(srv('routes/coder.js'), /href: '\/account'/);
  assert.match(srv('routes/widgets.js'), /account: platform \? `\$\{platform\}\/account` : null/);
  for (const f of ['services/apiKeyExpiry.js', 'routes/coder.js', 'routes/widgets.js']) {
    assert.doesNotMatch(srv(f), /settings#account/, `${f} still links /settings#account`);
  }
});
