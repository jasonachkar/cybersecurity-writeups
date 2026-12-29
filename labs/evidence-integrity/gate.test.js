'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');

const keys = crypto.generateKeyPairSync('ed25519');
const other = crypto.generateKeyPairSync('ed25519');
const artifact = Buffer.from('release-1.0.0 bytes');
const lib = () => import('./gate.mjs');

async function run(change = () => {}) {
  const { digest, gate, sign } = await lib();
  const reports = ['sast', 'deps'].map(scanner => ({ record: { scanner, runId: 'run-2', status: 'completed', findings: [], artifactDigest: digest(artifact) } }));
  const input = { required: ['sast', 'deps'], reports, runId: 'run-2', artifact, publicKey: keys.publicKey };
  for (const r of reports) r.signature = sign(r.record, keys.privateKey);
  await change(input, (report, key = keys.privateKey) => { report.signature = sign(report.record, key); });
  return gate(input);
}

test('complete, signed, matching evidence passes (positive control)', async () => {
  assert.equal((await run()).decision, 'pass');
});
test('a finding blocks, and still blocks when another scanner is missing', async () => {
  const change = (input, resign) => { input.reports[0].record.findings = ['sql-injection']; resign(input.reports[0]); };
  assert.equal((await run(change)).decision, 'block');
  assert.equal((await run((i, r) => { change(i, r); i.reports.pop(); })).decision, 'block');
});
test('every way of losing evidence is incomplete, never pass', async () => {
  const cases = {
    'missing scanner': i => i.reports.pop(),
    'tool failure': (i, resign) => { i.reports[1].record.status = 'error'; resign(i.reports[1]); },
    'no findings field': (i, resign) => { delete i.reports[1].record.findings; resign(i.reports[1]); },
    'stale run': (i, resign) => { i.reports[1].record.runId = 'run-1'; resign(i.reports[1]); },
    'duplicate reports': i => i.reports.push(i.reports[1]),
    'edited after signing': i => { i.reports[1].record.findings = []; i.reports[1].record.note = 'x'; },
    'unexpected signer': (i, resign) => resign(i.reports[1], other.privateKey),
    'same version, changed bytes': i => { i.artifact = Buffer.from('release-1.0.0 bytes!'); },
    'nothing required': i => { i.required = []; },
  };
  for (const [name, change] of Object.entries(cases)) assert.equal((await run(change)).decision, 'incomplete', name);
});
test('host rules keep four states apart', async () => {
  const { evaluate } = await lib();
  const rule = { appliesTo: 'linux', fact: 'ptraceScope', badValue: 0 };
  const facts = (...list) => ({ platform: 'linux', ptraceScope: list });
  assert.equal(evaluate(rule, facts({ collected: true, value: 0 })), 'present');
  assert.equal(evaluate(rule, facts({ collected: true, value: 1 })), 'absent');
  assert.equal(evaluate(rule, facts()), 'unknown');
  assert.equal(evaluate(rule, facts({ collected: false })), 'unknown');
  assert.equal(evaluate(rule, facts({ collected: true, value: 0 }, { collected: true, value: 1 })), 'unknown');
  assert.equal(evaluate(rule, { platform: 'windows' }), 'not-applicable');
});
test('a reused PID or a reboot is a different process', async () => {
  const { processKey } = await lib();
  const p = { bootId: 'b1', pidNamespace: 4026531836, pid: 4242, startTicks: 100 };
  for (const change of [{ startTicks: 900 }, { bootId: 'b2' }, { pidNamespace: 4026532000 }]) assert.notEqual(processKey(p), processKey({ ...p, ...change }));
});
test('silence does not resolve a finding', async () => {
  const { drift } = await lib();
  const before = { a: 'present', b: 'present', c: 'present', d: 'present' };
  assert.deepEqual(drift(before, { a: 'absent', b: 'present', c: 'unknown' }), { a: 'resolved', b: 'open', c: 'unverified', d: 'unverified' });
});
