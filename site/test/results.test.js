'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');

const load = () => import('../results.mjs');
const P = 'identity-broker/';
const step = (tests, trace) => ({ trace, guard: tests ? { tests } : undefined });
const res = (o) => new Map(Object.entries(o).map(([k, v]) => [P + k, v]));
const okFetch = (files) => async (u) => {
  if (!(u in files)) return { ok: false, status: 404 };
  return { ok: true, status: 200, json: async () => files[u] };
};

test('stepStatus is none with an empty map', async () => {
  const { stepStatus } = await load();
  assert.equal(stepStatus(step(['A-01']), new Map(), 'exchange'), 'none');
});

test('stepStatus is pass when every test passes', async () => {
  const { stepStatus } = await load();
  const r = res({ 'A-01': 'pass', 'A-02': 'pass', 'flow-exchange': 'pass' });
  assert.equal(stepStatus(step(['A-01', 'A-02'], 'kms.sign'), r, 'exchange'), 'pass');
});

test('stepStatus is fail when any test fails', async () => {
  const { stepStatus } = await load();
  const r = res({ 'A-01': 'pass', 'A-02': 'fail' });
  assert.equal(stepStatus(step(['A-01', 'A-02']), r, 'exchange'), 'fail');
});

test('stepStatus fails even when other tests have no result', async () => {
  const { stepStatus } = await load();
  assert.equal(stepStatus(step(['A-01', 'A-02']), res({ 'A-02': 'fail' }), 'exchange'), 'fail');
});

test('stepStatus is none when only some tests have a result', async () => {
  const { stepStatus } = await load();
  assert.equal(stepStatus(step(['A-01', 'A-02']), res({ 'A-01': 'pass' }), 'exchange'), 'none');
});

test('stepStatus is none for a step without tests or trace', async () => {
  const { stepStatus } = await load();
  assert.equal(stepStatus(step(undefined), res({ 'A-01': 'pass' }), 'exchange'), 'none');
});

test('a traced step reads flow-<id>, or flow-<id>-scene-<n> in a drill flow', async () => {
  const { stepStatus } = await load();
  const r = res({ 'flow-exchange': 'pass', 'flow-tokdrills-scene-2': 'fail' });
  assert.equal(stepStatus(step(undefined, 'a.b'), r, 'exchange'), 'pass');
  assert.equal(stepStatus(step(undefined, 'a.b'), r, 'tokdrills', 2), 'fail');
  assert.equal(stepStatus(step(undefined, 'a.b'), r, 'tokdrills', 1), 'none');
});

test('loadResults is empty when every fetch returns 404', async () => {
  const { loadResults } = await load();
  const m = await loadResults(okFetch({}), ['a.json', 'b.json']);
  assert.equal(m.size, 0);
});

test('loadResults merges every file that exists and keeps a fail', async () => {
  const { loadResults } = await load();
  const f = okFetch({
    'a.json': [{ test_id: P + 'A-01', result: 'pass' }, { test_id: P + 'A-02', result: 'fail' }],
    'b.json': [{ test_id: P + 'A-02', result: 'pass' }, { test_id: P + 'A-03', result: 'pass' }],
  });
  const m = await loadResults(f, ['a.json', 'missing.json', 'b.json']);
  assert.equal(m.size, 3);
  assert.equal(m.get(P + 'A-02'), 'fail');
});

test('loadResults skips a file that is not valid or a fetch that throws', async () => {
  const { loadResults } = await load();
  const f = async (u) => {
    if (u === 'x') throw new Error('offline');
    return { ok: true, status: 200, json: async () => ({ not: 'an array' }) };
  };
  assert.equal((await loadResults(f, ['x', 'y'])).size, 0);
});
