'use strict';
const lib = require('./lib');

function fail(msg) {
  console.log(`::error::${lib.escapeData(msg)}`);
  process.exitCode = 1;
}

async function fresh(env, audience) {
  const idToken = await lib.requestIdToken(env, audience);
  if (!lib.validToken(idToken)) throw new Error('OIDC token response was malformed');
  lib.mask(idToken);
  return idToken;
}

function printDenial(reason, auditId, idToken) {
  const line = `ibroker denied: ${lib.safeReason(reason)} (audit_id ${lib.safeAuditId(auditId)})`;
  console.log(`::error::${lib.escapeData(line)}`);
  console.log(line);
  for (const [k, v] of Object.entries(lib.safeClaims(idToken))) console.log(`  ${k}: ${lib.cleanText(v)}`);
}

async function run(env) {
  const role = lib.input(env, 'role');
  if (!role) throw new Error('input role is required');
  const brokerUrl = lib.checkBrokerUrl(lib.input(env, 'broker-url'));
  const audience = lib.input(env, 'audience');
  const body = { role };
  const repos = lib.input(env, 'repositories').split(',').map((s) => s.trim()).filter(Boolean);
  if (repos.length) body.repositories = repos;
  const perms = lib.input(env, 'permissions');
  if (perms) {
    try {
      body.permissions = JSON.parse(perms);
    } catch {
      throw new Error('input permissions must be a JSON object');
    }
    if (body.permissions === null || typeof body.permissions !== 'object' || Array.isArray(body.permissions)) {
      throw new Error('input permissions must be a JSON object');
    }
  }

  let idToken = await fresh(env, audience);
  let res = await lib.exchange(brokerUrl, idToken, body);
  if (res.status === 0 || res.status === 503) {
    // The OIDC jti is single use, so the retry needs a new token.
    idToken = await fresh(env, audience);
    res = await lib.exchange(brokerUrl, idToken, body);
  }

  if (res.status === 200 && res.body && !lib.validToken(res.body.token)) {
    printDenial('BAD_RESPONSE', 'none', idToken);
    process.exitCode = 1;
    return;
  }
  if (res.status === 200 && res.body) {
    const token = res.body.token;
    lib.mask(token);
    if (env.GITHUB_OUTPUT) lib.setOutput(env.GITHUB_OUTPUT, 'token', token);
    if (env.GITHUB_STATE) {
      lib.setOutput(env.GITHUB_STATE, 'token', token);
      lib.setOutput(env.GITHUB_STATE, 'api', env.GITHUB_API_URL || 'https://api.github.com');
    }
    return;
  }
  const reason = (res.body && res.body.reason) || (res.status === 0 ? 'BROKER_UNREACHABLE' : `HTTP_${res.status}`);
  const auditId = (res.body && res.body.audit_id) || 'none';
  printDenial(reason, auditId, idToken);
  process.exitCode = 1;
}

if (require.main === module) {
  run(process.env).catch((err) => fail(err.message));
}

module.exports = { run };
