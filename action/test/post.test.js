'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const crypto = require('node:crypto');
const { listen, runScript } = require('./helpers');

const POST = path.join(__dirname, '..', 'post.js');
const lib = require('../lib');

async function gh(status) {
  return listen((rec, res) => { res.writeHead(status); res.end(); });
}

test('post revokes the installation token', async () => {
  const g = await gh(204);
  const tok = 'ghs_' + crypto.randomBytes(8).toString('hex');
  try {
    const r = await runScript(POST, { STATE_token: tok, STATE_api: g.url });
    assert.equal(r.code, 0, r.stdout);
    assert.equal(g.reqs.length, 1);
    assert.equal(g.reqs[0].method, 'DELETE');
    assert.equal(g.reqs[0].url, '/installation/token');
    assert.equal(g.reqs[0].headers.authorization, `Bearer ${tok}`);
    assert.equal(g.reqs[0].headers.accept, 'application/vnd.github+json');
  } finally { await g.close(); }
});

test('post with empty state does nothing', async () => {
  const g = await gh(204);
  try {
    const r = await runScript(POST, { STATE_token: '', STATE_api: g.url });
    assert.equal(r.code, 0);
    assert.equal(g.reqs.length, 0);
  } finally { await g.close(); }
});

test('second revoke is harmless (401, 404 are success)', async () => {
  for (const status of [401, 404]) {
    const g = await gh(status);
    try {
      const r = await runScript(POST, { STATE_token: 'x'.repeat(12), STATE_api: g.url });
      assert.equal(r.code, 0);
      assert.ok(!/warning/i.test(r.stdout + r.stderr));
      assert.equal((await lib.revoke(g.url, 'y'.repeat(12))).ok, true);
    } finally { await g.close(); }
  }
});

test('other errors warn but never fail', async () => {
  const g = await gh(500);
  try {
    const r = await runScript(POST, { STATE_token: 'x'.repeat(12), STATE_api: g.url });
    assert.equal(r.code, 0);
    assert.match(r.stdout, /::warning::/);
  } finally { await g.close(); }
});

test('unreachable api warns but never fails', async () => {
  const g = await gh(204);
  const url = g.url;
  await g.close();
  const r = await runScript(POST, { STATE_token: 'x'.repeat(12), STATE_api: url });
  assert.equal(r.code, 0);
  assert.match(r.stdout, /::warning::/);
});

test('revoke does not follow redirects', async () => {
  const other = await gh(204);
  const g = await listen((rec, res) => { res.writeHead(307, { location: `${other.url}/installation/token` }); res.end(); });
  try {
    const r = await lib.revoke(g.url, 'x'.repeat(12));
    assert.equal(r.ok, false);
    assert.equal(other.reqs.length, 0);
  } finally { await g.close(); await other.close(); }
});
