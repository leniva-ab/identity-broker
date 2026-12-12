'use strict';
const lib = require('./lib');

async function run(env) {
  const token = env.STATE_token || '';
  if (!token) return;
  const api = env.STATE_api || 'https://api.github.com';
  const r = await lib.revoke(api, token);
  if (!r.ok) console.log(`::warning::ibroker token revoke failed (HTTP ${r.status}); it expires on its own`);
}

if (require.main === module) {
  run(process.env).catch(() => console.log('::warning::ibroker token revoke failed'));
}

module.exports = { run };
