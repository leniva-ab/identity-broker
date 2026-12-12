'use strict';
const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');

// Builds a JWT-shaped string at run time; the signature is random and never valid.
function fakeJwt(claims) {
  const sig = crypto.randomBytes(24).toString('base64url');
  return { jwt: `${b64({ alg: 'RS256' })}.${b64(claims)}.${sig}`, sig };
}

function listen(handler) {
  return new Promise((resolve) => {
    const reqs = [];
    const srv = http.createServer((req, res) => {
      const chunks = [];
      req.on('data', (c) => chunks.push(c));
      req.on('end', () => {
        const rec = { method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString() };
        reqs.push(rec);
        handler(rec, res, reqs.length);
      });
    });
    srv.listen(0, '127.0.0.1', () => {
      resolve({ srv, reqs, url: `http://127.0.0.1:${srv.address().port}`, close: () => new Promise((r) => srv.close(r)) });
    });
  });
}

function json(res, status, body) {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

function tmpFiles() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ibroker-action-'));
  const out = path.join(dir, 'output');
  const state = path.join(dir, 'state');
  fs.writeFileSync(out, '');
  fs.writeFileSync(state, '');
  return { dir, out, state, cleanup: () => fs.rmSync(dir, { recursive: true, force: true }) };
}

function runScript(script, env) {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [script], { env: { PATH: process.env.PATH, ...env } });
    let stdout = '';
    let stderr = '';
    p.stdout.on('data', (d) => (stdout += d));
    p.stderr.on('data', (d) => (stderr += d));
    p.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

module.exports = { fakeJwt, listen, json, tmpFiles, runScript };
