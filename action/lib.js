'use strict';
const fs = require('node:fs');
const crypto = require('node:crypto');

const TIMEOUT_MS = 30000;
const SAFE_CLAIMS = [
  'repository', 'repository_id', 'repository_owner_id', 'ref', 'ref_protected', 'sha',
  'job_workflow_ref', 'job_workflow_sha', 'workflow_ref', 'event_name', 'environment',
  'runner_environment', 'run_id', 'run_attempt', 'actor',
];

function escapeData(s) {
  return String(s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

// Masks each line separately: the runner masks one line per command.
function mask(value, out = process.stdout) {
  for (const line of String(value).split(/\r\n|\r|\n/)) {
    if (line) out.write(`::add-mask::${escapeData(line)}\n`);
  }
}

const TOKEN_RE = /^[\x21-\x7e]{1,4096}$/;
const validToken = (t) => typeof t === 'string' && TOKEN_RE.test(t);

function cleanText(v, max = 200) {
  let s = String(v).replace(/[\x00-\x1f\x7f]/g, ' ').slice(0, max);
  if (s.trimStart().startsWith('::')) s = `_${s}`;
  return s;
}

function safeReason(r) {
  return typeof r === 'string' && /^[A-Z0-9_]{1,64}$/.test(r) ? r : 'INVALID_REASON';
}

function safeAuditId(a) {
  return typeof a === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(a) ? a : 'invalid';
}

function appendFile(path, line) {
  fs.appendFileSync(path, line.endsWith('\n') ? line : `${line}\n`);
}

// A random delimiter keeps a value from closing the heredoc early.
function setOutput(path, name, value) {
  const delim = `ghadelimiter_${crypto.randomBytes(16).toString('hex')}`;
  appendFile(path, `${name}<<${delim}\n${value}\n${delim}`);
}

function input(env, name) {
  const up = name.toUpperCase();
  const v = env[`INPUT_${up}`] ?? env[`INPUT_${up.replace(/-/g, '_')}`] ?? '';
  return v.trim();
}

function checkBrokerUrl(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error('broker-url must be https (http only for localhost)');
  }
  const loopback = u.hostname === '127.0.0.1' || u.hostname === 'localhost';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) {
    throw new Error('broker-url must be https (http only for localhost)');
  }
  return raw.replace(/\/+$/, '');
}

async function requestIdToken(env, audience) {
  const base = env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const tok = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!base || !tok) {
    throw new Error('id-token: write permission is required (ACTIONS_ID_TOKEN_REQUEST_URL is not set)');
  }
  const url = `${base}&audience=${encodeURIComponent(audience)}`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${tok}`, Accept: 'application/json' },
    redirect: 'error',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`OIDC token request failed: HTTP ${res.status}`);
  const body = await res.json();
  if (!body || typeof body.value !== 'string' || !body.value) throw new Error('OIDC token response had no value');
  return body.value;
}

// Network errors surface as status 0 so the caller can treat them like a 503.
async function exchange(url, idToken, body) {
  let res;
  try {
    res = await fetch(`${url}/v1/tokens`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${idToken}`, 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      redirect: 'error',
    signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (err) {
    return { status: 0, body: null, error: err };
  }
  let parsed = null;
  try {
    parsed = await res.json();
  } catch {
    parsed = null;
  }
  return { status: res.status, body: parsed };
}

async function revoke(apiUrl, token) {
  try {
    const res = await fetch(`${apiUrl.replace(/\/+$/, '')}/installation/token`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json' },
      redirect: 'error',
    signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    return { ok: [204, 401, 404].includes(res.status), status: res.status };
  } catch (err) {
    return { ok: false, status: 0, error: err };
  }
}

function safeClaims(jwt) {
  try {
    const payload = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString('utf8'));
    const out = {};
    for (const k of SAFE_CLAIMS) if (k in payload) out[k] = cleanText(payload[k]);
    return out;
  } catch {
    return {};
  }
}

module.exports = { escapeData, validToken, cleanText, safeReason, safeAuditId, mask, appendFile, setOutput, input, checkBrokerUrl, requestIdToken, exchange, revoke, safeClaims, SAFE_CLAIMS };
