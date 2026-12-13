const PREFIX = 'identity-broker/';

// A flow with scenes (the drills) reports one result per scene, so sceneNo is that scene's 1-based index.
export function stepStatus(step, results, flowId, sceneNo) {
  const ids = ((step.guard && step.guard.tests) || []).map((t) => PREFIX + t);
  if (step.trace) ids.push(PREFIX + 'flow-' + flowId + (sceneNo ? '-scene-' + sceneNo : ''));
  if (!ids.length) return 'none';
  const got = ids.map((id) => results.get(id));
  if (got.includes('fail')) return 'fail';
  return got.every((r) => r === 'pass') ? 'pass' : 'none';
}

export async function loadResultFiles(fetchFn, urls) {
  const results = new Map();
  const files = [];
  for (const url of urls) {
    let rows;
    try {
      const r = await fetchFn(url);
      if (!r.ok) continue;
      rows = await r.json();
    } catch (e) {
      continue;
    }
    if (!Array.isArray(rows)) continue;
    files.push(url);
    for (const row of rows) {
      if (!row || typeof row.test_id !== 'string') continue;
      if (results.get(row.test_id) !== 'fail') results.set(row.test_id, row.result);
    }
  }
  return { results, files };
}

export async function loadResults(fetchFn, urls) {
  return (await loadResultFiles(fetchFn, urls)).results;
}
