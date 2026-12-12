'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { fakeJwt, listen, json, tmpFiles, runScript } = require('./helpers');

const MAIN = path.join(__dirname, '..', 'main.js');

async function setup({ brokerHandler, oidcClaims }) {
  const claims = oidcClaims || { repository: 'o/r', ref: 'refs/heads/main', sub: 'repo:o/r:ref:refs/heads/main', actor: 'bob' };
  let minted = 0;
  const issued = [];
  const oidc = await listen((rec, res) => {
    const { jwt, sig } = fakeJwt({ ...claims, jti: `j${++minted}` });
    issued.push({ jwt, sig });
    json(res, 200, { value: jwt });
  });
  const broker = await listen(brokerHandler);
  const files = tmpFiles();
  const env = {
    ACTIONS_ID_TOKEN_REQUEST_URL: `${oidc.url}/token?api-version=2.0`,
    ACTIONS_ID_TOKEN_REQUEST_TOKEN: crypto.randomBytes(8).toString('hex'),
    GITHUB_OUTPUT: files.out,
    GITHUB_STATE: files.state,
    GITHUB_API_URL: 'https://api.example.test',
    INPUT_ROLE: 'deploy',
    'INPUT_BROKER-URL': broker.url,
    INPUT_AUDIENCE: 'ibroker-aud',
  };
  const done = async () => { await oidc.close(); await broker.close(); files.cleanup(); };
  return { oidc, broker, files, env, issued, done };
}

const okBody = (tok) => ({ token: tok, expires_at: '2030-01-01T00:00:00Z', repositories: ['r'], permissions: {}, policy_bundle: 'b', audit_id: 'a1' });

test('masks before output and state; writes heredoc output and state', async () => {
  const tok = 'ghs_' + crypto.randomBytes(12).toString('hex');
  const s = await setup({ brokerHandler: (rec, res) => json(res, 200, okBody(tok)) });
  try {
    const r = await runScript(MAIN, s.env);
    assert.equal(r.code, 0, r.stderr + r.stdout);
    assert.ok(r.stdout.includes(`::add-mask::${tok}`));
    assert.ok(r.stdout.includes(`::add-mask::${s.issued[0].jwt}`));
    const out = fs.readFileSync(s.files.out, 'utf8');
    const m = out.match(/^token<<(\S+)\n([^\n]*)\n(\S+)\n$/);
    assert.ok(m, out);
    assert.equal(m[1], m[3]);
    assert.match(m[1], /^[A-Za-z0-9_]{20,}$/);
    assert.equal(m[2], tok);
    const st = fs.readFileSync(s.files.state, 'utf8');
    assert.match(st, /^token<<(\S+)\n/);
    assert.ok(st.includes(`\n${tok}\n`));
    assert.ok(st.includes('https://api.example.test\n'));
    assert.ok(!r.stdout.replace(`::add-mask::${tok}`, '').includes(tok));
    // request shape
    const req = s.broker.reqs[0];
    assert.equal(req.method, 'POST');
    assert.equal(req.url, '/v1/tokens');
    assert.equal(req.headers.authorization, `Bearer ${s.issued[0].jwt}`);
    assert.deepEqual(JSON.parse(req.body), { role: 'deploy' });
    assert.match(s.oidc.reqs[0].url, /&audience=ibroker-aud$/);
    assert.equal(s.oidc.reqs[0].headers.authorization, `Bearer ${s.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}`);
  } finally { await s.done(); }
});

test('sends repositories and permissions', async () => {
  const s = await setup({ brokerHandler: (rec, res) => json(res, 200, okBody('x'.repeat(10))) });
  try {
    const r = await runScript(MAIN, { ...s.env, INPUT_REPOSITORIES: 'a, b ,', INPUT_PERMISSIONS: '{"contents":"read"}' });
    assert.equal(r.code, 0, r.stdout);
    assert.deepEqual(JSON.parse(s.broker.reqs[0].body), { role: 'deploy', repositories: ['a', 'b'], permissions: { contents: 'read' } });
  } finally { await s.done(); }
});

test('denial prints reason, audit_id, safe claims only; exit 1', async () => {
  const s = await setup({
    oidcClaims: { repository: 'o/r', ref: 'refs/heads/x', actor: 'bob', sub: 'secret-sub-claim', email: 'e@x' },
    brokerHandler: (rec, res) => json(res, 403, { reason: 'NO_MATCHING_RULE', audit_id: 'aud-42' }),
  });
  try {
    const r = await runScript(MAIN, s.env);
    assert.equal(r.code, 1);
    const all = r.stdout + r.stderr;
    assert.ok(all.includes('ibroker denied: NO_MATCHING_RULE (audit_id aud-42)'));
    assert.ok(all.includes('repository'));
    assert.ok(all.includes('refs/heads/x'));
    assert.ok(!all.includes('secret-sub-claim'));
    assert.ok(!all.includes('e@x'));
    assert.ok(!all.replace(`::add-mask::${s.issued[0].jwt}`, '').includes(s.issued[0].jwt));
    assert.ok(!all.includes(s.issued[0].sig.slice(0, 16)) || all.includes(`::add-mask::${s.issued[0].jwt}`));
    const printed = all.split('\n').filter((l) => !l.startsWith('::add-mask::')).join('\n');
    assert.ok(!printed.includes(s.issued[0].sig));
    assert.equal(fs.readFileSync(s.files.out, 'utf8'), '');
  } finally { await s.done(); }
});

test('503 then success: one retry with a fresh OIDC token', async () => {
  const s = await setup({ brokerHandler: (rec, res, n) => (n === 1 ? json(res, 503, { reason: 'STORE_UNAVAILABLE', audit_id: 'a' }) : json(res, 200, okBody('tok-' + crypto.randomBytes(6).toString('hex')))) });
  try {
    const r = await runScript(MAIN, s.env);
    assert.equal(r.code, 0, r.stdout);
    assert.equal(s.broker.reqs.length, 2);
    assert.equal(s.oidc.reqs.length, 2);
    const a = s.broker.reqs[0].headers.authorization;
    const b = s.broker.reqs[1].headers.authorization;
    assert.notEqual(a, b);
  } finally { await s.done(); }
});

test('persistent 503 retries only once then fails', async () => {
  const s = await setup({ brokerHandler: (rec, res) => json(res, 503, { reason: 'KMS_UNAVAILABLE', audit_id: 'a9' }) });
  try {
    const r = await runScript(MAIN, s.env);
    assert.equal(r.code, 1);
    assert.equal(s.broker.reqs.length, 2);
    assert.ok((r.stdout + r.stderr).includes('ibroker denied: KMS_UNAVAILABLE (audit_id a9)'));
  } finally { await s.done(); }
});

test('403 is not retried', async () => {
  const s = await setup({ brokerHandler: (rec, res) => json(res, 403, { reason: 'OIDC_INVALID', audit_id: 'a' }) });
  try {
    const r = await runScript(MAIN, s.env);
    assert.equal(r.code, 1);
    assert.equal(s.broker.reqs.length, 1);
    assert.equal(s.oidc.reqs.length, 1);
  } finally { await s.done(); }
});

test('network error retries once with a fresh OIDC token', async () => {
  const s = await setup({ brokerHandler: (rec, res, n) => (n === 1 ? res.socket.destroy() : json(res, 200, okBody('tok-' + crypto.randomBytes(6).toString('hex')))) });
  try {
    const r = await runScript(MAIN, s.env);
    assert.equal(r.code, 0, r.stdout + r.stderr);
    assert.equal(s.oidc.reqs.length, 2);
  } finally { await s.done(); }
});

test('http broker-url rejected unless loopback; https required', async () => {
  const s = await setup({ brokerHandler: (rec, res) => json(res, 200, okBody('t')) });
  try {
    for (const u of ['http://broker.example.test', 'ftp://127.0.0.1', 'not a url']) {
      const r = await runScript(MAIN, { ...s.env, 'INPUT_BROKER-URL': u });
      assert.equal(r.code, 1, u);
      assert.match(r.stdout + r.stderr, /broker-url must be https/);
    }
    assert.equal(s.oidc.reqs.length, 0);
    const ok = await runScript(MAIN, { ...s.env, 'INPUT_BROKER-URL': s.broker.url.replace('127.0.0.1', 'localhost') });
    assert.equal(ok.code, 0, ok.stdout + ok.stderr);
  } finally { await s.done(); }
});

test('reads INPUT_BROKER_URL fallback', async () => {
  const s = await setup({ brokerHandler: (rec, res) => json(res, 200, okBody('t')) });
  try {
    const env = { ...s.env };
    env.INPUT_BROKER_URL = env['INPUT_BROKER-URL'];
    delete env['INPUT_BROKER-URL'];
    const r = await runScript(MAIN, env);
    assert.equal(r.code, 0, r.stdout);
  } finally { await s.done(); }
});

test('missing id-token env fails with permission message', async () => {
  const s = await setup({ brokerHandler: (rec, res) => json(res, 200, okBody('t')) });
  try {
    const env = { ...s.env };
    delete env.ACTIONS_ID_TOKEN_REQUEST_URL;
    delete env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
    const r = await runScript(MAIN, env);
    assert.equal(r.code, 1);
    assert.match(r.stdout + r.stderr, /id-token: write permission is required/);
    assert.equal(s.broker.reqs.length, 0);
  } finally { await s.done(); }
});

test('injection: hostile reason and claims cannot emit workflow commands', async () => {
  const s = await setup({
    oidcClaims: { repository: 'o/r\n::add-mask::y', actor: '::stop-commands::z' },
    brokerHandler: (rec, res) => json(res, 403, { reason: 'X\n::add-mask::y', audit_id: 'a\n::b' }),
  });
  try {
    const r = await runScript(MAIN, s.env);
    assert.equal(r.code, 1);
    const lines = (r.stdout + r.stderr).split('\n');
    for (const l of lines) {
      if (l.startsWith('::')) assert.ok(/^::(add-mask|error)::/.test(l), l);
      assert.ok(!l.startsWith('::add-mask::y'), l);
      assert.ok(!l.startsWith('::stop-commands'), l);
    }
    assert.ok(lines.includes('ibroker denied: INVALID_REASON (audit_id invalid)'));
  } finally { await s.done(); }
});

test('state forgery: token with newline is rejected, nothing written', async () => {
  const bad = 'abc\napi=https://evil.example/';
  const s = await setup({ brokerHandler: (rec, res) => json(res, 200, okBody(bad)) });
  try {
    const r = await runScript(MAIN, s.env);
    assert.equal(r.code, 1);
    assert.ok(r.stdout.includes('BAD_RESPONSE'));
    assert.ok(!(r.stdout + r.stderr).includes('evil.example'));
    assert.equal(fs.readFileSync(s.files.state, 'utf8'), '');
    assert.equal(fs.readFileSync(s.files.out, 'utf8'), '');
  } finally { await s.done(); }
});

test('redirect from broker is not followed', async () => {
  const other = await listen((rec, res) => json(res, 200, okBody('t')));
  const s = await setup({ brokerHandler: (rec, res) => { res.writeHead(307, { location: `${other.url}/v1/tokens` }); res.end(); } });
  try {
    const r = await runScript(MAIN, s.env);
    assert.equal(r.code, 1);
    assert.equal(other.reqs.length, 0);
  } finally { await s.done(); await other.close(); }
});
