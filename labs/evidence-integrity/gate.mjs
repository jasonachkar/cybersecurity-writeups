// Release and host evidence with explicit states. Absence of a finding is never treated as evidence of safety.
import crypto from 'node:crypto';

export const digest = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
export const sign = (record, key) => crypto.sign(null, Buffer.from(JSON.stringify(record)), key).toString('base64');
const signed = (entry, key) => {
  try { return crypto.verify(null, Buffer.from(JSON.stringify(entry.record)), key, Buffer.from(entry.signature, 'base64')); } catch { return false; }
};

/** pass | block | incomplete. A tool that did not finish is incomplete, not clean. */
export function gate({ required, reports, runId, artifact, publicKey }) {
  const reasons = [];
  let blocked = false;
  for (const scanner of required) {
    const entries = reports.filter(r => r.record?.scanner === scanner && r.record.runId === runId);
    if (entries.length !== 1) { reasons.push(`${scanner}: ${entries.length ? 'conflicting reports' : 'no report for this run'}`); continue; }
    const [entry] = entries;
    if (!signed(entry, publicKey)) { reasons.push(`${scanner}: signature rejected`); continue; }
    const { status, findings, artifactDigest } = entry.record;
    if (artifactDigest !== digest(artifact)) { reasons.push(`${scanner}: report is for different bytes`); continue; }
    if (status !== 'completed' || !Array.isArray(findings)) { reasons.push(`${scanner}: did not complete`); continue; }
    if (findings.length) { blocked = true; reasons.push(`${scanner}: ${findings.length} finding(s)`); }
  }
  const incomplete = reasons.some(r => !r.endsWith('finding(s)'));
  return { decision: blocked ? 'block' : incomplete || !required.length ? 'incomplete' : 'pass', reasons };
}

/** Four states for a host rule: present, absent, unknown, not-applicable. */
export function evaluate(rule, facts) {
  if (rule.appliesTo && facts.platform !== rule.appliesTo) return 'not-applicable';
  const observations = facts[rule.fact] ?? [];
  const values = new Set(observations.filter(o => o.collected).map(o => o.value));
  if (values.size !== 1) return 'unknown'; // nothing collected, or collectors disagree
  return values.has(rule.badValue) ? 'present' : 'absent';
}

/** Process identity survives PID reuse and reboots. */
export const processKey = p => [p.bootId, p.pidNamespace, p.pid, p.startTicks].join(':');

/** A finding is resolved only by positive evidence of absence. */
export function drift(before, after) {
  return Object.fromEntries(Object.entries(before).filter(([, state]) => state === 'present')
    .map(([id]) => [id, after[id] === 'absent' ? 'resolved' : after[id] === 'present' ? 'open' : 'unverified']));
}
