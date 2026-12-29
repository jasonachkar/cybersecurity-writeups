'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const NOW = Date.parse('2026-12-29T13:00:00Z');
const names = ['ci-to-deploy', 'workload-to-data', 'cross-tenant'];
const load = name => JSON.parse(fs.readFileSync(path.join(__dirname, '../scenarios', `${name}.json`), 'utf8'));
const lib = () => import('../analyzer.mjs');

/** Apply a change to one edge of a copy of the scenario and return the single resulting path. */
async function mutate(name, index, change, now = NOW) {
  const scenario = load(name);
  change(scenario.edges[index], scenario);
  return (await lib()).analyze(scenario, now)[0];
}

for (const name of names) {
  test(`${name}: the fully evidenced baseline is demonstrated (positive control)`, async () => {
    const [result] = (await lib()).analyze(load(name), NOW);
    assert.equal(result.verdict, 'demonstrated');
    assert.equal(result.earliestBreak, null);
  });

  test(`${name}: a current denial on any one edge, in any dimension, breaks the path`, async () => {
    const scenario = load(name);
    for (let i = 0; i < scenario.edges.length; i++) {
      for (const dimension of (await lib()).DIMENSIONS) {
        const result = await mutate(name, i, edge => { edge.facts[dimension].result = 'deny'; });
        assert.equal(result.verdict, 'broken', `${scenario.edges[i].id}/${dimension}`);
        assert.equal(result.earliestBreak, scenario.edges[i].id);
      }
    }
  });
}

test('missing evidence is unknown, never exploitable', async () => {
  const gaps = [
    edge => { delete edge.facts.identity; },
    edge => { delete edge.facts.identity.source; },
    edge => { delete edge.facts.identity.observedAt; },
    edge => { delete edge.facts.identity.maxAgeHours; },
    edge => { edge.facts.identity.result = 'probably'; },
    edge => { edge.facts.identity.observedAt = '2030-01-01T00:00:00Z'; },
  ];
  for (const gap of gaps) assert.equal((await mutate('ci-to-deploy', 1, gap)).verdict, 'unknown');
});

test('stale evidence loses both its allow and its deny', async () => {
  const later = NOW + 30 * 3_600_000;
  assert.equal((await mutate('ci-to-deploy', 1, () => {}, later)).verdict, 'unknown');
  assert.equal((await mutate('ci-to-deploy', 1, edge => { edge.facts.identity.result = 'deny'; }, later)).verdict, 'unknown');
});

test('configuration alone can rule a step out but cannot demonstrate it', async () => {
  const configured = edge => { edge.facts.authorization.kind = 'configuration'; };
  assert.equal((await mutate('ci-to-deploy', 2, configured)).verdict, 'plausible');
  const denied = edge => { configured(edge); edge.facts.authorization.result = 'deny'; };
  assert.equal((await mutate('ci-to-deploy', 2, denied)).verdict, 'broken');
});

test('network and identity are judged separately', async () => {
  const noRoute = await mutate('workload-to-data', 2, edge => { edge.facts.network.result = 'deny'; });
  assert.equal(noRoute.edges[2].facts.identity.state, 'allow');
  assert.equal(noRoute.verdict, 'broken');
  const noTrust = await mutate('workload-to-data', 2, edge => { edge.facts.identity.result = 'deny'; });
  assert.equal(noTrust.edges[2].facts.network.state, 'allow');
  assert.equal(noTrust.verdict, 'broken');
});

test('breaks are counted per independent control, not per edge', async () => {
  const two = await mutate('cross-tenant', 1, (edge, scenario) => {
    edge.facts.authorization.result = 'deny';
    scenario.edges[2].facts.authorization.result = 'deny';
  });
  assert.equal(two.independentBreaks, 2);
  const shared = await mutate('cross-tenant', 1, (edge, scenario) => {
    edge.facts.authorization.result = 'deny';
    scenario.edges[2].facts.authorization.result = 'deny';
    scenario.edges[2].control = edge.control;
  });
  assert.equal(shared.independentBreaks, 1);
});

test('one denied route does not hide a second open one', async () => {
  const scenario = load('ci-to-deploy');
  const alternate = structuredClone(scenario.edges[2]);
  alternate.id = 'role-updates-function-code';
  scenario.edges.push(alternate);
  scenario.edges[2].facts.authorization.result = 'deny';
  const verdicts = (await lib()).analyze(scenario, NOW).map(p => p.verdict).sort();
  assert.deepEqual(verdicts, ['broken', 'demonstrated']);
});

test('cycles terminate and an unreachable impact yields no path', async () => {
  const scenario = load('cross-tenant');
  scenario.edges.push({ ...structuredClone(scenario.edges[0]), id: 'back', from: 'application', to: 'tenant-a' });
  assert.equal((await lib()).analyze(scenario, NOW).length, 1);
  scenario.impact = 'somewhere-else';
  assert.equal((await lib()).analyze(scenario, NOW).length, 0);
});

test('drift raises an alert when a denied case stops being denied', async () => {
  const before = load('ci-to-deploy');
  before.edges[1].facts.identity.result = 'deny';
  const after = load('ci-to-deploy');
  assert.deepEqual((await lib()).drift(before, after, NOW), [{ edge: 'oidc-assumes-role', alert: 'a denied case is no longer denied', now: 'demonstrated' }]);
  assert.deepEqual((await lib()).drift(after, after, NOW), []);
});
