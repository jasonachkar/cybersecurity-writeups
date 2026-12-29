#!/usr/bin/env node
// Evidence-backed attack-path analyzer: a path is a conditional argument, not a line in a graph.
// Usage: node labs/attack-path/analyzer.mjs <scenario.json> [--now <ISO time>] [--json]
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

export const DIMENSIONS = ['network', 'identity', 'authorization', 'exploitability'];
const HOUR = 3_600_000;

/** One fact about one edge. Anything not positively established stays unknown. */
export function judgeFact(fact, now) {
  if (!fact) return { state: 'unknown', reason: 'no evidence' };
  const { result, observedAt, maxAgeHours, source, kind } = fact;
  if (!['allow', 'deny'].includes(result)) return { state: 'unknown', reason: 'no decision recorded' };
  if (!source) return { state: 'unknown', reason: 'no provenance' };
  const age = (now - Date.parse(observedAt)) / HOUR;
  if (!Number.isFinite(age) || age < 0) return { state: 'unknown', reason: 'observation time is missing or in the future' };
  if (!(maxAgeHours > 0) || age > maxAgeHours) return { state: 'unknown', reason: 'evidence is stale' };
  // Intended configuration is not runtime proof: it can rule a step out, never confirm it happens.
  if (result === 'allow' && kind === 'configuration') return { state: 'unverified', reason: 'configuration only' };
  return { state: result, reason: `${kind ?? 'runtime'} evidence` };
}

/** An edge needs every applicable dimension; one current denial breaks it. */
export function judgeEdge(edge, now) {
  const facts = Object.fromEntries(DIMENSIONS.filter(d => !(edge.notApplicable ?? []).includes(d))
    .map(d => [d, judgeFact(edge.facts?.[d], now)]));
  const states = Object.values(facts).map(f => f.state);
  const state = states.length === 0 ? 'unknown'
    : states.includes('deny') ? 'broken'
    : states.includes('unknown') ? 'unknown'
    : states.includes('unverified') ? 'plausible'
    : 'demonstrated';
  return { id: edge.id, from: edge.from, to: edge.to, control: edge.control ?? null, state, facts };
}

/** All simple paths from the foothold to the impact node, each judged by its weakest edge. */
export function analyze(scenario, now = Date.now()) {
  const edges = scenario.edges.map(edge => judgeEdge(edge, now));
  const next = Map.groupBy(edges, edge => edge.from);
  const paths = [];
  const walk = (node, trail, seen) => {
    if (node === scenario.impact) { paths.push(trail); return; }
    for (const edge of next.get(node) ?? []) if (!seen.has(edge.to)) walk(edge.to, [...trail, edge], new Set([...seen, edge.to]));
  };
  walk(scenario.foothold, [], new Set([scenario.foothold]));
  return paths.map(trail => {
    const states = trail.map(e => e.state);
    const verdict = states.includes('broken') ? 'broken'
      : states.includes('unknown') ? 'unknown'
      : states.includes('plausible') ? 'plausible'
      : 'demonstrated';
    return {
      verdict,
      steps: trail.map(e => e.id),
      earliestBreak: trail.find(e => e.state === 'broken')?.id ?? null,
      independentBreaks: new Set(trail.filter(e => e.state === 'broken').map(e => e.control ?? e.id)).size,
      unknowns: trail.filter(e => e.state === 'unknown').map(e => e.id),
      edges: trail,
    };
  });
}

/** What changed between two collections: the signals the article says should alert. */
export function drift(before, after, now = Date.now()) {
  const old = new Map(before.edges.map(e => [e.id, judgeEdge(e, now)]));
  return after.edges.flatMap(e => {
    const was = old.get(e.id), is = judgeEdge(e, now);
    if (!was) return [{ edge: e.id, alert: 'new edge' }];
    if (was.state === 'broken' && is.state !== 'broken') return [{ edge: e.id, alert: 'a denied case is no longer denied', now: is.state }];
    return [];
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const file = args.find(a => a.endsWith('.json'));
  if (!file) { console.error('usage: analyzer.mjs <scenario.json> [--now <ISO>] [--json]'); process.exit(2); }
  const nowArg = args.includes('--now') ? Date.parse(args[args.indexOf('--now') + 1]) : Date.now();
  const scenario = JSON.parse(fs.readFileSync(file, 'utf8'));
  const paths = analyze(scenario, nowArg);
  if (args.includes('--json')) console.log(JSON.stringify(paths, null, 2));
  else {
    console.log(scenario.title);
    for (const path of paths) {
      console.log(`\n  ${path.verdict.toUpperCase()}${path.earliestBreak ? `  (earliest break: ${path.earliestBreak})` : ''}`);
      for (const edge of path.edges) {
        const why = Object.entries(edge.facts).map(([d, f]) => `${d}=${f.state}`).join(' ');
        console.log(`    ${edge.state.padEnd(12)} ${edge.id}: ${why}`);
      }
    }
    if (!paths.length) console.log('  no path in this graph (that is not proof none exists)');
  }
}
