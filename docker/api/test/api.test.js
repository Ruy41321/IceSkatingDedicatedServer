'use strict';
// End-to-end API tests against the development stack (docker-compose.dev.yml): a real API,
// PostgreSQL and Mailpit. No token is ever returned by a route, so links are read from the
// captured emails exactly as a person would.
//
//   make dev-up && make test
//   (env: API_URL, INTERNAL_URL, MAILPIT_URL, INTERNAL_API_SECRET)

const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');

const API = process.env.API_URL || 'http://localhost:8090/api/v1';
const ORIGIN = new URL(API).origin;
const INTERNAL = process.env.INTERNAL_URL || 'http://localhost:8092/api/v1';
const MAILPIT = process.env.MAILPIT_URL || 'http://localhost:8025';
const INTERNAL_SECRET = process.env.INTERNAL_API_SECRET;

const run = crypto.randomBytes(3).toString('hex');
const PASSWORD = 'correct horse battery';

async function call(method, url, body, headers = {}) {
  const response = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json', ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { text }; }
  return { status: response.status, data, headers: response.headers };
}

const api = (method, path, body, headers) => call(method, API + path, body, headers);
const internal = (method, path, body) => call(method, INTERNAL + path, body, { 'X-Internal-Token': INTERNAL_SECRET });

const newMap = (map_name, fields) => internal('POST', '/maps/new', {
  map_name, difficulty: 5, min_moves: 31, grid: 'MMMMM\nMIGEM\nMMMMM', ...fields,
});

async function mailsTo(address) {
  const r = await call('GET', `${MAILPIT}/api/v1/search?query=${encodeURIComponent(`to:"${address}"`)}`);
  return r.data.messages || [];
}

// Waits for the n-th email to an address and returns the token from its link.
async function linkToken(address, n = 1) {
  for (let i = 0; i < 50; i++) {
    const messages = await mailsTo(address);
    if (messages.length >= n) {
      // Mailpit lists newest first.
      const message = await call('GET', `${MAILPIT}/api/v1/message/${messages[0].ID}`);
      const match = /(https?:\/\/\S+[?&]token=([\w-]+)\S*)/.exec(message.data.Text);
      assert.ok(match, 'the email contains a link with a token');
      return { url: match[1], token: match[2], subject: message.data.Subject };
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error(`no email #${n} for ${address}`);
}

function newUser(tag) {
  return { username: `t${run}${tag}`, email: `T${run}${tag}@Example.test`, password: PASSWORD };
}

async function registerVerified(tag) {
  const user = newUser(tag);
  const r = await api('POST', '/auth/register', { ...user, lang: 'en' });
  assert.equal(r.status, 201);
  const { token } = await linkToken(user.email.toLowerCase());
  assert.equal((await api('POST', '/auth/verify-email', { token })).status, 200);
  return user;
}

test('health answers on both listeners', async () => {
  assert.equal((await api('GET', '/health')).data.status, 'ok');
  assert.equal((await call('GET', `${INTERNAL}/health`)).data.status, 'ok');
});

test('registration validates its input', async () => {
  const user = newUser('v');
  assert.equal((await api('POST', '/auth/register', { ...user, password: 'short' })).data.field, 'password');
  assert.equal((await api('POST', '/auth/register', { ...user, email: 'not-an-email' })).data.field, 'email');
  assert.equal((await api('POST', '/auth/register', { ...user, username: 'bad name!' })).data.field, 'username');
  assert.equal((await api('POST', '/auth/register', { username: user.username })).status, 400);
});

test('register -> verification email -> verify -> login -> refresh -> logout', async () => {
  const user = newUser('a');
  const email = user.email.toLowerCase();

  const reg = await api('POST', '/auth/register', { ...user, lang: 'it' });
  assert.equal(reg.status, 201);
  assert.equal(reg.data.verificationEmailSent, true);
  assert.equal(reg.data.user.email, email, 'email stored lowercased');
  assert.equal(reg.data.accessToken, undefined, 'registration does not log in');

  assert.equal((await api('POST', '/auth/register', { ...user, email: `x${email}` })).data.code, 'username_taken');
  assert.equal((await api('POST', '/auth/register', { ...user, username: `${user.username}x` })).data.code, 'email_taken');

  // Not verified yet: correct password -> 403, wrong password -> the generic 401.
  assert.equal((await api('POST', '/auth/login', { login: user.username, password: PASSWORD })).data.code, 'email_not_verified');
  assert.equal((await api('POST', '/auth/login', { login: user.username, password: 'wrong password' })).data.code, 'invalid_credentials');

  const mail = await linkToken(email);
  assert.match(mail.subject, /Ice Skating/);
  assert.ok(mail.url.startsWith(`${ORIGIN}/verify-email?`), 'link built from PUBLIC_BASE_URL');
  assert.match(mail.url, /lang=it/);

  // Opening the page (as a mail scanner would) does not consume the token.
  const page = await fetch(mail.url);
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('cache-control'), 'no-store');
  assert.match(await page.text(), /auth\.js/);

  assert.equal((await api('POST', '/auth/verify-email', { token: mail.token })).status, 200);
  assert.equal((await api('POST', '/auth/verify-email', { token: mail.token })).data.code, 'invalid_or_expired_token', 'single use');

  // Login by username (any case) or by email.
  const byEmail = await api('POST', '/auth/login', { login: user.email, password: PASSWORD });
  assert.equal(byEmail.status, 200);
  const login = await api('POST', '/auth/login', { login: user.username.toUpperCase(), password: PASSWORD });
  assert.equal(login.status, 200);
  assert.equal(login.data.tokenType, 'Bearer');
  assert.ok(login.data.expiresIn > 0);
  assert.equal(login.data.user.username, user.username);
  assert.equal(login.data.user.mapsCompleted, 0);

  const verify = await api('GET', '/auth/verify', undefined, { Authorization: `Bearer ${login.data.accessToken}` });
  assert.equal(verify.data.valid, true);
  assert.equal(verify.data.user.id, login.data.user.id);
  assert.equal(typeof verify.data.user.rank, 'number');
  assert.equal((await api('GET', '/auth/verify', undefined, { Authorization: 'Bearer forged.token.here' })).status, 401);

  // Refresh rotates; replaying the rotated token revokes the whole family.
  const r1 = await api('POST', '/auth/refresh', { refreshToken: login.data.refreshToken });
  assert.equal(r1.status, 200);
  assert.notEqual(r1.data.refreshToken, login.data.refreshToken);
  assert.equal((await api('POST', '/auth/refresh', { refreshToken: login.data.refreshToken })).status, 401, 'replay refused');
  assert.equal((await api('POST', '/auth/refresh', { refreshToken: r1.data.refreshToken })).status, 401, 'family revoked');

  // The other login (by email) is a separate family and still works; logout ends it.
  assert.equal((await api('POST', '/auth/logout', { refreshToken: byEmail.data.refreshToken })).status, 204);
  assert.equal((await api('POST', '/auth/refresh', { refreshToken: byEmail.data.refreshToken })).status, 401);
});

test('emails and their pages speak the language of the game', async () => {
  const subjects = { it: /Conferma/, en: /Confirm your/, es: /Confirma tu/, fr: /Confirme ton/, de: /Bestätige/, pt_BR: /Confirme sua/, constructor: /Confirm your/ };
  const page = (await call('GET', `${ORIGIN}/auth-ui/auth.js`)).data.text;
  let n = 0;
  for (const [lang, subject] of Object.entries(subjects)) {
    const user = newUser(`l${n++}`);
    assert.equal((await api('POST', '/auth/register', { ...user, lang })).status, 201);
    const mail = await linkToken(user.email.toLowerCase());
    assert.match(mail.subject, subject, lang);
    const expected = lang === 'constructor' ? 'en' : lang; // Unknown languages get English
    assert.equal(new URL(mail.url).searchParams.get('lang'), expected);
    assert.match(page, new RegExp(`^ {4}${expected}: \\{`, 'm'), `auth.js has the texts in ${expected}`);
  }
});

test('password reset: always 202, single-use link, revokes sessions', async () => {
  const user = await registerVerified('r');
  const email = user.email.toLowerCase();
  const session = await api('POST', '/auth/login', { login: user.username, password: PASSWORD });
  assert.equal(session.status, 200);

  const unknown = await api('POST', '/auth/password-reset/request', { login: `nobody${run}@example.test` });
  assert.equal(unknown.status, 202);
  const known = await api('POST', '/auth/password-reset/request', { login: user.username, lang: 'en' });
  assert.equal(known.status, 202);
  assert.equal(known.data.message, unknown.data.message, 'same answer with or without an account');

  const mail = await linkToken(email, 2); // #1 is the verification email
  assert.ok(mail.url.startsWith(`${ORIGIN}/password-reset?`));
  assert.equal((await fetch(mail.url)).status, 200, 'page opens without consuming the token');

  const NEW = 'a brand new password';
  assert.equal((await api('POST', '/auth/password-reset/confirm', { token: mail.token, newPassword: 'short' })).status, 400);
  assert.equal((await api('POST', '/auth/password-reset/confirm', { token: mail.token, newPassword: NEW })).status, 200);
  assert.equal((await api('POST', '/auth/password-reset/confirm', { token: mail.token, newPassword: NEW })).data.code, 'invalid_or_expired_token');

  assert.equal((await api('POST', '/auth/refresh', { refreshToken: session.data.refreshToken })).status, 401, 'old sessions revoked');
  assert.equal((await api('POST', '/auth/login', { login: user.username, password: PASSWORD })).status, 401, 'old password refused');
  assert.equal((await api('POST', '/auth/login', { login: user.username, password: NEW })).status, 200);
});

test('resend verification: new link works, old one dies, at most 3 mails per recipient per 15 min', async () => {
  const user = newUser('s');
  const email = user.email.toLowerCase();
  assert.equal((await api('POST', '/auth/register', user)).status, 201); // mail #1
  const first = await linkToken(email, 1);

  for (let i = 0; i < 4; i++) {
    assert.equal((await api('POST', '/auth/verify-email/resend', { login: email })).status, 202);
  }
  const latest = await linkToken(email, 3);
  await new Promise((resolve) => setTimeout(resolve, 1000));
  assert.equal((await mailsTo(email)).length, 3, 'recipient budget: 3 mails in 15 minutes');

  assert.equal((await api('POST', '/auth/verify-email', { token: first.token })).status, 400, 'superseded link refused');
  assert.equal((await api('POST', '/auth/verify-email', { token: latest.token })).status, 200);
  // Already verified: still 202, nothing sent.
  assert.equal((await api('POST', '/auth/verify-email/resend', { login: email })).status, 202);
});

test('internal routes: only on the internal listener, only with the shared secret', async () => {
  assert.ok(INTERNAL_SECRET, 'INTERNAL_API_SECRET must be set for this test');
  assert.equal((await api('POST', '/maps/new', { map_name: 'x', difficulty: 1 })).status, 404, 'not on the public listener');
  assert.equal((await call('POST', `${INTERNAL}/maps/new`, { map_name: 'abc' })).status, 401, 'no secret');
  assert.equal((await call('GET', `${INTERNAL}/auth/verify`, undefined, { 'X-Internal-Token': 'wrong' })).status, 401, 'wrong secret');

  const a = await registerVerified('g');
  const b = await registerVerified('h');
  const la = await api('POST', '/auth/login', { login: a.username, password: PASSWORD });
  const lb = await api('POST', '/auth/login', { login: b.username, password: PASSWORD });
  const idA = la.data.user.id;
  const idB = lb.data.user.id;

  // The game server authenticates peers with the client's access token.
  const verify = await call('GET', `${INTERNAL}/auth/verify`, undefined, {
    'X-Internal-Token': INTERNAL_SECRET, Authorization: `Bearer ${la.data.accessToken}`,
  });
  assert.equal(verify.data.user.username, a.username);

  const mapName = `map_${run}`;
  const created = await newMap(mapName);
  assert.equal(created.status, 201);
  assert.equal((await newMap(mapName)).status, 409);
  assert.equal((await newMap(`bad_${run}`, { grid: 'MMM\nMXM' })).status, 400, 'unknown tile');
  assert.equal((await newMap(`bad_${run}`, { min_moves: 0 })).status, 400);
  const mapId = created.data.mapId;

  const found = await internal('GET', `/maps/uncompleted?difficulty=5&user_id1=${idA}&user_id2=${idB}`);
  assert.equal(found.status, 200);
  assert.match(found.data.grid, /^M+\n/);

  assert.equal((await internal('POST', '/maps/update-stats', { map_name: mapName, incr_played: true, incr_completed: false })).status, 200);
  assert.equal((await internal('POST', '/maps/update-stats', { map_name: mapName, incr_played: false, incr_completed: false })).status, 400);

  const done = await internal('POST', '/maps/user-completed', { user_id: idA, map_id: mapId, completation_strike: 2 });
  assert.equal(done.status, 201);
  assert.equal(done.data.newCompletedCount, 1);
  assert.equal((await internal('POST', '/maps/user-completed', { user_id: idA, map_id: mapId, completation_strike: 2 })).status, 409);
  assert.equal((await internal('POST', '/ranked/user-completed', { user_id: idB, map_id: mapId, completation_strike: 7 })).status, 201);
  assert.equal((await internal('POST', '/maps/user-completed', { user_id: 999999999, map_id: mapId, completation_strike: 0 })).status, 404);

  const max = await internal('POST', '/users/max-maps-completed', { user_ids: [idA, idB] });
  assert.equal(max.data.max_maps_completed, 1);
  assert.equal((await internal('POST', '/users/max-maps-completed', { user_ids: [] })).status, 400);

  // Leaderboards (public).
  const ranked = await api('GET', '/leaderboard?limit=100');
  assert.ok(ranked.data.leaderboard.some((row) => row.username === b.username && row.best_score === 7 && Number.isInteger(row.position)));
  const levels = await api('GET', '/leaderboard/levels?limit=100');
  assert.ok(levels.data.leaderboard.some((row) => row.username === a.username && row.map_completed === 1));
  const me = await api('GET', '/auth/verify', undefined, { Authorization: `Bearer ${lb.data.accessToken}` });
  assert.equal(me.data.user.bestScore, 7);
});

test('maps: new for both players, growing with the target, varied; the reserve counts the ones nobody completed', async () => {
  const [a, b, c] = await Promise.all(['i', 'j', 'k'].map(async (prefix) => {
    const user = await registerVerified(prefix);
    return (await api('POST', '/auth/login', { login: user.username, password: PASSWORD })).data.user.id;
  }));
  // Values no generated map has, so that maps already in the database are never the closest ones.
  const low = 400;
  const high = 600;
  const ids = {};
  for (const base of [low, high]) {
    ids[base] = [];
    for (let i = 0; i < 5; i++) {
      const map = await newMap(`t${base + i}_${run}`, { difficulty: 3, min_moves: base });
      ids[base].push(map.data.mapId);
    }
  }
  const reserve = async () => (await internal('GET', '/maps/reserve')).data.reserve;
  const pick = async (target, one, two) =>
    (await internal('GET', `/maps/uncompleted?difficulty=3&user_id1=${one}&user_id2=${two}&target_moves=${target}`)).data.mapId;
  const complete = (user_id, map_id) => internal('POST', '/maps/user-completed', { user_id, map_id, completation_strike: 0 });

  const picked = new Set();
  for (let i = 0; i < 40; i++) picked.add(await pick(high, a, b));
  assert.ok([...picked].every((id) => ids[high].includes(id)), 'only the closest to the target');
  assert.ok(picked.size > 1, 'not always the same one');
  assert.ok(ids[low].includes(await pick(low, a, b)));

  const before = await reserve();
  assert.equal(before.length, 5);
  // a and b completed different maps: together they only get the ones left
  await complete(a, ids[high][0]);
  await complete(b, ids[high][1]);
  await complete(a, ids[high][1]);
  assert.equal((await reserve())[2], before[2] - 2, 'a map completed twice leaves the reserve once');
  for (let i = 0; i < 20; i++) assert.ok(!ids[high].slice(0, 2).includes(await pick(high, a, b)));
  const forC = new Set();
  for (let i = 0; i < 60; i++) forC.add(await pick(high, c, c));
  assert.ok(forC.has(ids[high][0]) || forC.has(ids[high][1]), 'still new for somebody else');
  // Out of the way of the next runs: nobody gets these maps again in the development database
  for (const id of [...ids[low], ...ids[high]]) await complete(c, id);
});

test('delete account: needs the token and the password, removes the user and all their data', async () => {
  const user = await registerVerified('d');
  const login = await api('POST', '/auth/login', { login: user.username, password: PASSWORD });
  const other = await api('POST', '/auth/login', { login: user.email, password: PASSWORD });
  const auth = { Authorization: `Bearer ${login.data.accessToken}` };
  const userId = login.data.user.id;
  const mapName = `del_${run}`;
  const map = await newMap(mapName);
  assert.equal((await internal('POST', '/maps/user-completed', { user_id: userId, map_id: map.data.mapId, completation_strike: 1 })).status, 201);

  assert.equal((await api('POST', '/auth/delete-account', { password: PASSWORD })).status, 401, 'no token');
  assert.equal((await api('POST', '/auth/delete-account', { password: 'wrong password' }, auth)).data.code, 'invalid_credentials');
  assert.equal((await api('POST', '/auth/delete-account', {}, auth)).status, 400, 'password required');
  assert.equal((await api('GET', '/auth/verify', undefined, auth)).status, 200, 'still there after the refusals');

  assert.equal((await api('POST', '/auth/delete-account', { password: PASSWORD }, auth)).status, 204);
  assert.equal((await api('GET', '/auth/verify', undefined, auth)).status, 401, 'access token dead');
  assert.equal((await api('POST', '/auth/refresh', { refreshToken: login.data.refreshToken })).status, 401, 'session revoked');
  assert.equal((await api('POST', '/auth/refresh', { refreshToken: other.data.refreshToken })).status, 401, 'every session revoked');
  assert.equal((await api('POST', '/auth/login', { login: user.username, password: PASSWORD })).data.code, 'invalid_credentials');
  assert.equal((await internal('POST', '/users/max-maps-completed', { user_ids: [userId] })).data.max_maps_completed, 0, 'user row gone');
  assert.equal((await api('POST', '/auth/delete-account', { password: PASSWORD }, auth)).status, 401, 'nothing left to delete');

  // Username and email are free again.
  assert.equal((await api('POST', '/auth/register', { ...user, lang: 'en' })).status, 201);
});
