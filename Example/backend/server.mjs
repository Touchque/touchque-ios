#!/usr/bin/env node
// Demo Shop: the backend of the Touchque Mobile SDK example apps.
//
// A DEMO FOR A SEPARATE TEST WORKSPACE. Run it with an API key of a Touchque
// workspace that has no real users, and never expose it on a network you do
// not trust: its sign-in takes an e-mail address and nothing else.
//
// It plays the shop (the partner): its own customer sign-in, the Touchque API
// key that never leaves this server, and the partner calls of the Mobile SDK:
//   POST /mobile/enrollments   a one-time token the app hands to the SDK's enroll
//   POST /login/request        "approve this new delivery address / this payment"
//   GET  /login/status/{id}    did the customer approve?
//   GET  /mobile/devices       the phones that approve for the customer
// plus the webhook Touchque sends to the shop (MOBILE_PUSH: a real shop sends
// that push to the phone with its own APNs or FCM key; this demo only logs it).
//
// Its routes (JSON; after sign-in, send "Authorization: Bearer <session>"):
//   POST /demo/session               { email } -> { session, email }: the shop's sign-in
//   POST /demo/mobile/enroll         { replace? } -> 201 { enrollmentToken, expiresAt }
//   POST /demo/address               { address } -> { requestId, number }: approve a new delivery address
//   GET  /demo/requests/{requestId}  -> { requestId, status }: one of the customer's own requests
//   GET  /demo/mobile/devices        -> { devices }: the phones that approve for the customer
//   GET  /                           the shop's website: a checkout the customer approves in the app
//   POST /demo/web/checkout          {} -> { requestId, number }: that checkout's approval
//   POST /webhooks/touchque          the webhooks Touchque sends (MOBILE_PUSH, DEVICE_LINKED, decisions, ...)
//
// Safety rails, because a demo gets copied and left running:
// - Every customer is "demo-shop:<e-mail>" at Touchque, so the demo never acts
//   on the workspace's other users. Its two action types are DEMO_SHOP_*.
// - It listens on 127.0.0.1 unless HOST is set.
// - Moving approvals to another phone (replace) needs a sign-in younger than 5 minutes.
// - Approval pushes need a signed-in customer and are rate limited.
// - Webhooks need TQ_WEBHOOK_SECRET: signature, a +-300 s time window, no replays.
// - Request bodies are capped at 64 KB, clients get generic errors, and the log
//   never shows secrets, push tokens or whole e-mail addresses.
//
//   TQ_API_KEY=... TQ_API_SECRET=... TQ_WEBHOOK_SECRET=... node server.mjs
//
// Environment:
//   TQ_API_KEY, TQ_API_SECRET  an API key of the test workspace and its secret (required)
//   TQ_WEBHOOK_SECRET          the workspace's webhook signing secret: "Signing secret" under
//                              2FA API → Webhooks in the Touchque dashboard (without it, every webhook is refused)
//   TQ_API_URL                 the Touchque API (default https://api.touchque.com; http only for a loopback address)
//   HOST                       the address to listen on (default 127.0.0.1)
//   PORT                       the port to listen on (default 4600)
//   DEMO_NONCRITICAL           1 makes both demo action types non-critical, for tries on a simulator or
//                              emulator only: Touchque refuses critical approvals from those. Touchque
//                              then asks for a number only when the workspace's policy or its risk
//                              checks ask for one. A critical approval needs a real phone.
//
// Node.js 22 or later, no dependencies. Sessions and everything else live in memory.

import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';

if (Number(process.versions.node.split('.')[0]) < 22) {
  console.error('The Demo Shop backend needs Node.js 22 or later.');
  process.exit(1);
}

// ── Settings ──

const NAMESPACE = 'demo-shop:'; // every customer's externalUsername at Touchque starts with it
// Critical by default (number matching). DEMO_NONCRITICAL=1 is for simulator and emulator tries only:
// Touchque refuses critical approvals from those, so the types are made non-critical.
const NONCRITICAL = process.env.DEMO_NONCRITICAL === '1';
const ACTION_TYPES = [
  { type: 'DEMO_SHOP_CHANGE_ADDRESS', name: 'Change delivery address', description: 'A new address for your deliveries', critical: !NONCRITICAL },
  { type: 'DEMO_SHOP_PAYMENT', name: 'Pay on the website', description: 'A checkout on demo-shop.example', critical: !NONCRITICAL },
];
const BODY_LIMIT = 64 * 1024;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_SESSIONS = 10_000;
const REPLACE_WITHIN_MS = 5 * 60 * 1000; // replace: true only this soon after signing in
const PUSH_WINDOW_MS = 10 * 60 * 1000;
const PUSHES_PER_CUSTOMER = 10; // approval pushes per customer per window
const PUSHES_PER_CLIENT = 30; // approval pushes per network address per window
const WEBHOOK_TOLERANCE_MS = 300 * 1000;
const WEBHOOK_REPLAY_TTL_MS = 600 * 1000;
const MAX_TRACKED = 100_000;
const TOUCHQUE_TIMEOUT_MS = 15_000;

function fail(message) {
  console.error(message);
  process.exit(1);
}

function isLoopback(host) {
  const h = String(host).toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h === '::1' || /^127(\.\d{1,3}){3}$/.test(h);
}

// The Touchque API: an origin, https only (plain http only for a Touchque API on this machine).
function apiOrigin(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    fail('TQ_API_URL is not a URL. Leave it unset for https://api.touchque.com.');
  }
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/') {
    fail('TQ_API_URL must be an origin only, such as https://api.touchque.com.');
  }
  if (url.protocol === 'https:' || (url.protocol === 'http:' && isLoopback(url.hostname))) return url.origin;
  fail('TQ_API_URL must use https (plain http only for a loopback address such as localhost).');
}

const API_KEY = process.env.TQ_API_KEY || '';
const API_SECRET = process.env.TQ_API_SECRET || '';
const WEBHOOK_SECRET = process.env.TQ_WEBHOOK_SECRET || '';
const API_URL = apiOrigin(process.env.TQ_API_URL || 'https://api.touchque.com');
const HOST = process.env.HOST || '127.0.0.1';
const PORT = /^\d{1,5}$/.test(process.env.PORT || '4600') ? Number(process.env.PORT || 4600) : -1;
if (!API_KEY || !API_SECRET) fail('Set TQ_API_KEY and TQ_API_SECRET: an API key of a separate test workspace and its secret.');
if (PORT < 0 || PORT > 65535) fail('PORT must be a port number.');

// ── Logging: ids and masked addresses only ──

function log(message) {
  console.log(`${new Date().toISOString()} ${message}`);
}

// a***@example.com: enough to tell customers apart in the log, never the whole address.
function mask(email) {
  const at = email.lastIndexOf('@');
  return at > 0 ? `${email[0]}***${email.slice(at)}` : '***';
}

// A value from a request or a webhook, safe for one log line.
function clean(value) {
  return typeof value === 'string' && value ? value.replace(/[^\x20-\x7e]/g, '?').slice(0, 64) : '-';
}

// What failed, without the error's message (it can carry addresses or request data).
function failureName(err) {
  return clean([err?.cause?.code, err?.code, err?.name].find((v) => typeof v === 'string' && v) || 'Error');
}

// ── Touchque partner API ──
// Every call is signed: x-signature = HMAC-SHA256(API secret,
// METHOD:PATH_WITH_QUERY:TIMESTAMP:NONCE:SHA256(BODY)), where PATH_WITH_QUERY is
// the path and query exactly as they are sent (/mobile/devices?externalUsername=...).
// The Touchque server SDKs do this for you.

async function touchque(method, pathWithQuery, body) {
  const url = new URL(pathWithQuery, API_URL);
  const target = url.pathname + url.search; // what goes on the wire, and what is signed
  const raw = body === undefined ? '' : JSON.stringify(body);
  const timestamp = String(Date.now());
  const nonce = crypto.randomBytes(16).toString('hex');
  const bodyHash = crypto.createHash('sha256').update(raw).digest('hex');
  const signature = crypto.createHmac('sha256', API_SECRET).update(`${method}:${target}:${timestamp}:${nonce}:${bodyHash}`).digest('hex');
  let res;
  try {
    res = await fetch(url, {
      method,
      headers: {
        accept: 'application/json',
        ...(raw && { 'content-type': 'application/json' }),
        'x-api-key': API_KEY,
        'x-timestamp': timestamp,
        'x-nonce': nonce,
        'x-signature': signature,
      },
      body: raw || undefined,
      redirect: 'error', // a redirect would carry the signed headers elsewhere
      signal: AbortSignal.timeout(TOUCHQUE_TIMEOUT_MS),
    });
  } catch (err) {
    return { status: 0, body: {}, failure: failureName(err) };
  }
  let json = {};
  try {
    const parsed = JSON.parse(await res.text());
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) json = parsed;
  } catch {
    // not JSON: handled as an answer without a body
  }
  return { status: res.status, body: json, retryAfter: res.headers.get('retry-after') };
}

// Touchque did it (any 2xx answer).
const answered = (r) => r.status >= 200 && r.status < 300;

// The shop's two action types, made on the first approval. POST /action-types creates the type of
// that name or updates it, so it is safe on every start; the DEMO_SHOP_ names keep it off the
// workspace's own types.
let actionTypesReady = null;
function ensureActionTypes() {
  actionTypesReady ??= (async () => {
    for (const actionType of ACTION_TYPES) {
      const r = await touchque('POST', '/action-types', actionType);
      if (!answered(r)) return { r, what: 'POST /action-types' };
    }
    return null;
  })().then((failed) => {
    if (failed) actionTypesReady = null; // asked again on the next approval
    return failed;
  }, (err) => {
    actionTypesReady = null;
    throw err;
  });
  return actionTypesReady;
}

// Touchque refused a call. The customer's own refusals (a feature that is off, another phone
// approves, rate limits...) go back to the app with Touchque's code. A problem with the shop's
// own key or with reaching Touchque goes to the log, and the app gets a generic answer.
const CODE = /^[A-Za-z0-9_.:-]{1,64}$/;
const SHOP_KEY_REFUSALS = new Set([
  'SIGNATURE_INVALID', 'SIGNATURE_VERIFY_FAILED', 'API_KEY_INVALID', 'IP_BLOCKED', 'ACCESS_DENIED', 'Invalid API key',
  'Credential has been revoked', 'IP not allowed', 'Integration not found', 'credential_expired',
  'credential_org_access_revoked', 'insufficient_scope', 'integration_not_found',
]);
const UPSTREAM_PROBLEM = { code: 'touchque_unavailable', error: 'The shop could not complete this with Touchque. The demo backend log says why.' };

function relayRefusal(res, r, what) {
  const b = r.body;
  const code = [b.code, b.error].find((c) => typeof c === 'string' && CODE.test(c));
  log(`Touchque answered ${what}: ${r.status || `not reached (${r.failure})`}${code ? ` ${code}` : ''}`);
  const keyProblem = SHOP_KEY_REFUSALS.has(b.code) || SHOP_KEY_REFUSALS.has(b.error);
  if (r.status < 400 || r.status === 401 || r.status >= 500 || keyProblem) return send(res, 502, UPSTREAM_PROBLEM);
  const out = {};
  for (const k of ['code', 'error', 'message']) if (typeof b[k] === 'string' && b[k].length <= 300) out[k] = b[k];
  out.error ??= `Touchque refused the request (${r.status}).`;
  const retryAfter = r.retryAfter ?? (Number.isInteger(b.retryAfter) ? String(b.retryAfter) : null);
  send(res, r.status, out, retryAfter && /^\d{1,6}$/.test(retryAfter) ? { 'retry-after': retryAfter } : {});
}

// ── Sessions, the shop's own sign-in (a demo: an e-mail address and nothing else) ──

const sessions = new Map(); // token -> { email, createdAt }

function normalizeEmail(value) {
  if (typeof value !== 'string') return null;
  const email = value.trim().toLowerCase();
  return email.length <= 200 && /^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+$/.test(email) ? email : null;
}

function newSession(email) {
  while (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value);
  const token = crypto.randomBytes(24).toString('base64url');
  sessions.set(token, { email, createdAt: Date.now() });
  return token;
}

function sessionOf(req) {
  const m = /^Bearer ([A-Za-z0-9_-]{32})$/.exec(req.headers.authorization || '');
  const s = m && sessions.get(m[1]);
  if (!s) return null;
  if (Date.now() - s.createdAt > SESSION_TTL_MS) {
    sessions.delete(m[1]);
    return null;
  }
  return s;
}

// The customer's address as this server sees it, from the socket only. Behind a reverse proxy
// or a tunnel this is the proxy's address; a real shop takes the customer's address from the
// header its own proxy sets (and only from that proxy), never from a header any client can send.
// Touchque ignores loopback addresses.
function clientIp(req) {
  const address = (req.socket.remoteAddress || '').replace(/^::ffff:/, '');
  return net.isIP(address) ? address : undefined;
}

// ── Approvals the shop asked for, and its push limits ──

const asked = new Map(); // requestId -> { email, createdAt, status? }: a customer polls only their own
const pushTimes = new Map(); // limit key -> times of recent approval pushes

// Returns 0 when one more push is allowed (and counts it), else the seconds to wait.
function takePush(limits) {
  const now = Date.now();
  for (const [key, max] of limits) {
    const recent = (pushTimes.get(key) || []).filter((t) => now - t < PUSH_WINDOW_MS);
    pushTimes.set(key, recent);
    if (recent.length >= max) return Math.max(1, Math.ceil((recent[0] + PUSH_WINDOW_MS - now) / 1000));
  }
  for (const [key] of limits) pushTimes.get(key).push(now);
  return 0;
}

async function askApproval(req, res, session, type, details) {
  const wait = takePush([[`customer ${session.email}`, PUSHES_PER_CUSTOMER], [`client ${clientIp(req)}`, PUSHES_PER_CLIENT]]);
  if (wait) {
    log(`Too many approval pushes for ${mask(session.email)}: refused`);
    return send(res, 429, { code: 'rate_limited', error: 'Too many approvals asked. Try again in a few minutes.' }, { 'retry-after': String(wait) });
  }
  const failed = await ensureActionTypes();
  if (failed) return relayRefusal(res, failed.r, failed.what);
  const r = await touchque('POST', '/login/request', { externalUsername: NAMESPACE + session.email, type, details, clientIp: clientIp(req) });
  if (!answered(r)) return relayRefusal(res, r, 'POST /login/request');
  const { requestId, challengeCode } = r.body;
  if (typeof requestId !== 'string' || !UUID.test(requestId)) {
    log('Touchque answered POST /login/request without a request id');
    return send(res, 502, UPSTREAM_PROBLEM);
  }
  while (asked.size >= MAX_TRACKED) asked.delete(asked.keys().next().value);
  asked.set(requestId, { email: session.email, createdAt: Date.now() });
  log(`Approval asked for ${mask(session.email)}: ${type}, request ${requestId}`);
  send(res, 200, { requestId, number: typeof challengeCode === 'string' ? challengeCode : null });
}

// ── Webhooks: Touchque -> the shop ──
// Touchque signs the payload, without its `signature` member and with its top-level keys sorted,
// with HMAC-SHA256 under the workspace's webhook signing secret; x-signature carries the result.
// Checked over the raw body: the signature, then the signed timestamp (+-300 s), then the jti
// (each delivery once; remembered for 600 s, longer than any timestamp that still passes).

const seenWebhooks = new Map(); // jti -> forget after (ms)

function verifyWebhook(raw, headerSignature) {
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    return { problem: 'the body is not JSON' };
  }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return { problem: 'the body is not a JSON object' };
  const provided = typeof headerSignature === 'string' && headerSignature ? headerSignature : payload.signature;
  if (typeof provided !== 'string' || !provided) return { problem: 'no signature' };
  // No prototype: a top-level "__proto__" member stays an ordinary key of the signed text.
  const canonical = Object.create(null);
  for (const key of Object.keys(payload).sort()) if (key !== 'signature') canonical[key] = payload[key];
  const expected = Buffer.from(crypto.createHmac('sha256', WEBHOOK_SECRET).update(JSON.stringify(canonical)).digest('hex'));
  const given = Buffer.from(provided);
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    return { problem: 'the signature does not match (TQ_WEBHOOK_SECRET is the Signing secret under 2FA API → Webhooks, not the API key secret)' };
  }
  const sentAt = typeof payload.timestamp === 'string' ? Date.parse(payload.timestamp) : NaN;
  if (!Number.isFinite(sentAt) || Math.abs(Date.now() - sentAt) > WEBHOOK_TOLERANCE_MS) {
    return { problem: 'the timestamp is missing or more than 300 s from now' };
  }
  if (typeof payload.jti !== 'string' || !payload.jti) return { problem: 'no jti' };
  if ((seenWebhooks.get(payload.jti) || 0) > Date.now()) return { payload, replay: true };
  while (seenWebhooks.size >= MAX_TRACKED) seenWebhooks.delete(seenWebhooks.keys().next().value);
  seenWebhooks.set(payload.jti, Date.now() + WEBHOOK_REPLAY_TTL_MS);
  return { payload };
}

function handleWebhook(p) {
  const event = clean(typeof p.event === 'string' ? p.event : p.action);
  const user = typeof p.externalUsername === 'string' && p.externalUsername.startsWith(NAMESPACE)
    ? mask(p.externalUsername.slice(NAMESPACE.length)) : null;
  if (!user) return log(`Webhook ${event} for a user who is not a Demo Shop customer: ignored`);
  if (event === 'MOBILE_PUSH') {
    // A real shop sends p.alert and p.data with its own APNs / FCM key now: to p.pushToken when
    // the app gave Touchque its token, else to the phones it knows for this customer.
    return log(`MOBILE_PUSH for ${user} (${clean(p.platform)}, ${clean(p.kind)}, request ${clean(p.requestId)}): `
      + `a real shop sends this push with its own APNs or FCM key${p.pushToken ? ' to the token in the webhook' : ''}`);
  }
  log(`Webhook ${event} for ${user}${typeof p.requestId === 'string' ? `, request ${clean(p.requestId)}` : ''}`);
}

// ── HTTP ──

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SIGN_IN_FIRST = { code: 'not_signed_in', error: 'Sign in first.' };

function send(res, status, body, headers = {}) {
  if (res.headersSent) return;
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...headers,
  });
  res.end(JSON.stringify(body));
}

class BodyTooLarge extends Error {}

function readBody(req) {
  return new Promise((resolve, reject) => {
    if (Number(req.headers['content-length']) > BODY_LIMIT) return reject(new BodyTooLarge());
    const chunks = [];
    let size = 0;
    let done = false;
    req.on('data', (chunk) => {
      if (done) return; // over the limit: the rest is dropped
      size += chunk.length;
      if (size > BODY_LIMIT) {
        done = true;
        reject(new BodyTooLarge());
      } else {
        chunks.push(chunk);
      }
    });
    req.on('end', () => {
      if (!done) resolve(Buffer.concat(chunks).toString('utf8'));
      done = true;
    });
    req.on('error', (err) => {
      if (!done) reject(err);
      done = true;
    });
  });
}

// An app call's JSON object body, or null (the caller answers 400).
function jsonObject(raw) {
  try {
    const value = raw ? JSON.parse(raw) : {};
    return value && typeof value === 'object' && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

const BAD_JSON = { code: 'invalid_json', error: 'Send a JSON object.' };

const routes = {
  // The shop's sign-in. A demo takes the e-mail address as it is; a real shop checks the customer.
  'POST /demo/session': async (req, res, raw) => {
    const b = jsonObject(raw);
    if (!b) return send(res, 400, BAD_JSON);
    const email = normalizeEmail(b.email);
    if (!email) return send(res, 400, { code: 'invalid_email', error: 'Enter an e-mail address.' });
    const session = newSession(email);
    log(`Signed in: ${mask(email)}`);
    send(res, 200, { session, email });
  },

  // "Approve with this phone": a one-time enrollment token for exactly this customer.
  'POST /demo/mobile/enroll': async (req, res, raw) => {
    const s = sessionOf(req);
    if (!s) return send(res, 401, SIGN_IN_FIRST);
    const b = jsonObject(raw);
    if (!b || (b.replace !== undefined && typeof b.replace !== 'boolean')) return send(res, 400, BAD_JSON);
    // replace moves the approver role away from the phone that has it today, to whoever spends
    // the token: only right after a sign-in. A real shop checks the customer again here (a fresh
    // sign-in or a step-up) before it asks for replace.
    if (b.replace && Date.now() - s.createdAt > REPLACE_WITHIN_MS) {
      log(`replace refused for ${mask(s.email)}: signed in more than 5 minutes ago`);
      return send(res, 403, { code: 'sign_in_again', error: 'Sign in again to move approvals to this phone.' });
    }
    const r = await touchque('POST', '/mobile/enrollments', { externalUsername: NAMESPACE + s.email, ...(b.replace && { replace: true }) });
    if (!answered(r) || typeof r.body.enrollmentToken !== 'string') return relayRefusal(res, r, 'POST /mobile/enrollments');
    log(`Enrollment token for ${mask(s.email)}${b.replace ? ' (replace)' : ''}`);
    send(res, 201, { enrollmentToken: r.body.enrollmentToken, expiresAt: typeof r.body.expiresAt === 'string' ? r.body.expiresAt : null });
  },

  // The phones that approve for the signed-in customer (a GET with a query string).
  'GET /demo/mobile/devices': async (req, res) => {
    const s = sessionOf(req);
    if (!s) return send(res, 401, SIGN_IN_FIRST);
    const r = await touchque('GET', `/mobile/devices?${new URLSearchParams({ externalUsername: NAMESPACE + s.email })}`);
    if (!answered(r)) return relayRefusal(res, r, 'GET /mobile/devices');
    const text = (v) => (typeof v === 'string' ? v : null);
    const devices = (Array.isArray(r.body.devices) ? r.body.devices : []).filter((d) => d && typeof d === 'object').map((d) => ({
      deviceId: text(d.deviceId), platform: text(d.platform), status: text(d.status), enrolledAt: text(d.enrolledAt), lastSeenAt: text(d.lastSeenAt),
    }));
    send(res, 200, { devices });
  },

  // A sensitive change in the app.
  'POST /demo/address': async (req, res, raw) => {
    const s = sessionOf(req);
    if (!s) return send(res, 401, SIGN_IN_FIRST);
    const b = jsonObject(raw);
    if (!b) return send(res, 400, BAD_JSON);
    const address = typeof b.address === 'string' ? b.address.trim() : '';
    if (!address || address.length > 120 || /[\x00-\x1f\x7f]/.test(address)) {
      return send(res, 400, { code: 'invalid_address', error: 'Enter an address of at most 120 characters.' });
    }
    await askApproval(req, res, s, 'DEMO_SHOP_CHANGE_ADDRESS', [{ label: 'New delivery address', value: address }]);
  },

  // A checkout on the shop's website, for the customer signed in there.
  'POST /demo/web/checkout': async (req, res, raw) => {
    const s = sessionOf(req);
    if (!s) return send(res, 401, SIGN_IN_FIRST);
    if (!jsonObject(raw)) return send(res, 400, BAD_JSON);
    await askApproval(req, res, s, 'DEMO_SHOP_PAYMENT', [
      { label: 'Merchant', value: 'Demo Shop' },
      { label: 'Amount', value: '€49.90' },
      { label: 'Items', value: '2 × Coffee beans 500 g' },
    ]);
  },

  // Touchque -> the shop: MOBILE_PUSH, DEVICE_LINKED, decisions and the other events.
  'POST /webhooks/touchque': async (req, res, raw) => {
    if (!WEBHOOK_SECRET) {
      log('Webhook refused: TQ_WEBHOOK_SECRET is not set');
      return send(res, 503, { code: 'webhooks_off', error: 'This demo backend has no webhook signing secret.' });
    }
    const v = verifyWebhook(raw, req.headers['x-signature']);
    if (v.problem) {
      log(`Webhook refused: ${v.problem}`);
      return send(res, 401, { code: 'invalid_webhook', error: 'Webhook refused.' });
    }
    if (v.replay) {
      log(`Webhook ${clean(v.payload.jti)} was already handled: not handled again`);
      return send(res, 200, { ok: true, duplicate: true });
    }
    handleWebhook(v.payload);
    send(res, 200, { ok: true });
  },
};

// A customer polls their own approvals: GET /demo/requests/{requestId}.
async function requestStatus(req, res, requestId) {
  const s = sessionOf(req);
  if (!s) return send(res, 401, SIGN_IN_FIRST);
  const entry = UUID.test(requestId) ? asked.get(requestId) : undefined;
  if (!entry || entry.email !== s.email) return send(res, 404, { code: 'not_found', error: 'No such request.' });
  if (entry.status) return send(res, 200, { requestId, status: entry.status });
  const r = await touchque('GET', `/login/status/${requestId}`);
  if (!answered(r) || typeof r.body.status !== 'string') return relayRefusal(res, r, 'GET /login/status');
  if (r.body.status !== 'PENDING') entry.status = r.body.status; // final: no need to ask again
  send(res, 200, { requestId, status: r.body.status });
}

// ── The shop's website: a checkout approved in the app ──

const PAGE_STYLE = `body{font:16px system-ui,sans-serif;margin:0;background:#f4f7f6;color:#14211d}
main{max-width:420px;margin:40px auto;padding:24px;background:#fff;border-radius:16px}
h1{margin:0 0 4px;color:#0d7d66}
button{background:#0d7d66;color:#fff;border:0;border-radius:10px;padding:12px 18px;font-size:16px;width:100%}
input{width:100%;box-sizing:border-box;padding:12px;border:1px solid #cfd8d5;border-radius:10px;font-size:16px;margin:8px 0 16px}
.n{font-size:48px;font-weight:700;letter-spacing:4px;text-align:center;margin:16px 0}
.m{color:#5b6b66;font-size:14px}`;

const PAGE_SCRIPT = `const out = document.getElementById('out');
const line = (text, cls) => Object.assign(document.createElement('p'), { className: cls || 'm', textContent: text });
async function call(method, path, session, body) {
  const headers = {};
  if (body) headers['content-type'] = 'application/json';
  if (session) headers.authorization = 'Bearer ' + session;
  const r = await fetch(path, { method: method, headers: headers, body: body ? JSON.stringify(body) : undefined });
  const b = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(b.message || b.error || 'The shop answered ' + r.status);
  return b;
}
document.getElementById('pay').onclick = async () => {
  try {
    out.replaceChildren(line('Signing in...'));
    const signedIn = await call('POST', '/demo/session', null, { email: document.getElementById('e').value });
    const asked = await call('POST', '/demo/web/checkout', signedIn.session, {});
    const status = line('Waiting for your approval in the Demo Shop app...');
    out.replaceChildren(...(asked.number
      ? [line('Open the Demo Shop app and type this number:'), line(asked.number, 'n')]
      : [line('Approve the payment in the Demo Shop app.')]), status);
    for (let i = 0; i < 90; i++) {
      await new Promise((done) => setTimeout(done, 1000));
      const s = await call('GET', '/demo/requests/' + asked.requestId, signedIn.session);
      if (s.status !== 'PENDING') {
        status.textContent = s.status === 'CONFIRMED' ? 'Paid. Thank you!' : 'Payment not approved (' + String(s.status).toLowerCase() + ').';
        return;
      }
    }
    status.textContent = 'No answer from the app.';
  } catch (err) {
    out.replaceChildren(line(err.message));
  }
};`;

const PAGE = `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Demo Shop</title>
<style>${PAGE_STYLE}</style>
<main>
<h1>Demo Shop</h1>
<p class="m">Checkout · 2 × Coffee beans 500 g · <b>€49.90</b></p>
<label for="e">E-mail</label>
<input id="e" type="email" autocomplete="email" value="ada@demo-shop.example">
<button id="pay" type="button">Pay €49.90</button>
<div id="out" aria-live="polite"></div>
</main>
<script>${PAGE_SCRIPT}</script>
</html>`;

const inlineHash = (text) => `'sha256-${crypto.createHash('sha256').update(text, 'utf8').digest('base64')}'`;
const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'content-security-policy': `default-src 'none'; script-src ${inlineHash(PAGE_SCRIPT)}; style-src ${inlineHash(PAGE_STYLE)}; `
    + "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};

// ── Server ──

const server = http.createServer(async (req, res) => {
  let route = 'a request'; // what the log names: a route of this server, never the raw URL
  try {
    let pathname;
    try {
      ({ pathname } = new URL(req.url || '/', 'http://demo-shop.invalid'));
    } catch {
      return send(res, 400, { code: 'bad_request', error: 'Bad request.' });
    }
    if (req.method === 'GET' && pathname === '/') {
      res.writeHead(200, PAGE_HEADERS);
      return res.end(PAGE);
    }
    const status = req.method === 'GET' && /^\/demo\/requests\/([^/]+)$/.exec(pathname);
    if (status) {
      route = 'GET /demo/requests/{requestId}';
      return await requestStatus(req, res, status[1]);
    }
    const handler = routes[`${req.method} ${pathname}`];
    if (!handler) return send(res, 404, { code: 'not_found', error: 'Not found.' });
    route = `${req.method} ${pathname}`;
    let raw = '';
    if (req.method === 'POST') {
      if (!/^application\/json\s*(;|$)/i.test(req.headers['content-type'] || '')) {
        return send(res, 415, { code: 'unsupported_media_type', error: 'Send JSON (Content-Type: application/json).' });
      }
      raw = await readBody(req);
    }
    await handler(req, res, raw);
  } catch (err) {
    if (err instanceof BodyTooLarge) {
      return send(res, 413, { code: 'body_too_large', error: 'The request body is larger than 64 KB.' }, { connection: 'close' });
    }
    log(`Failed: ${route} (${failureName(err)})`);
    if (res.headersSent) res.destroy();
    else send(res, 500, { code: 'internal_error', error: 'Something went wrong. Try again.' });
  }
});
server.requestTimeout = 30_000;
server.headersTimeout = 20_000;

// Forget expired sessions, approvals, push counts and webhook ids.
setInterval(() => {
  const now = Date.now();
  for (const [token, s] of sessions) if (now - s.createdAt > SESSION_TTL_MS) sessions.delete(token);
  for (const [id, a] of asked) if (now - a.createdAt > 24 * 60 * 60 * 1000) asked.delete(id);
  for (const [key, times] of pushTimes) if (!times.some((t) => now - t < PUSH_WINDOW_MS)) pushTimes.delete(key);
  for (const [jti, until] of seenWebhooks) if (until <= now) seenWebhooks.delete(jti);
}, 60_000).unref();

server.on('error', (err) => fail(`Cannot listen on ${HOST} port ${PORT} (${failureName(err)}).`));
server.listen(PORT, HOST, () => {
  const { address, port } = server.address();
  log(`Demo Shop backend on http://${address.includes(':') ? `[${address}]` : address}:${port} (Touchque API: ${API_URL})`);
  if (!isLoopback(HOST)) {
    console.warn(`WARNING: listening on ${HOST}, not on a loopback address. Any device that can reach it can sign in `
      + 'to the demo with any e-mail address and ask approvals in your test workspace. Use it only on a network you '
      + 'trust, or keep the default (127.0.0.1) and reach it through an https tunnel.');
  }
  if (NONCRITICAL) {
    console.warn('DEMO_NONCRITICAL=1: the demo action types are made non-critical, for simulator and emulator '
      + 'tries only. Unset it to test critical approvals on a real phone.');
  }
  if (!WEBHOOK_SECRET) {
    console.warn('TQ_WEBHOOK_SECRET is not set: every webhook is refused (503). Set it to the signing secret shown '
      + 'under 2FA API → Webhooks in the Touchque dashboard.');
  }
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    server.closeAllConnections();
    server.close(() => process.exit(0));
  });
}
