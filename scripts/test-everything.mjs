#!/usr/bin/env node
// One command that runs every lab and check in this repository and says exactly what ran.
//   node scripts/test-everything.mjs            everything this machine can run
//   node scripts/test-everything.mjs --quick    no containers, clusters or provider downloads
//   node scripts/test-everything.mjs --only rls,network    selected suites
//   node scripts/test-everything.mjs --list
// A missing tool is reported as SKIPPED with the reason. It is never counted as a pass.
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(root, '.artifacts/verify');
const sh = command => ['bash', '-c', `set -euo pipefail\n${command}`];
const compose = (project, file) => `docker compose -p ${project} -f ${file}`;
const ssrf = compose('research-ssrf', 'vulnerability-research/mcp-tool-ssrf/lab/compose.yaml');
const bola = compose('research-bola', 'vulnerability-research/api-bola-multi-tenant/lab/compose.yaml');

export const SUITES = [
  ['repository', 'Repository checks and local lab suites', sh('npm run validate'), ['npm']],
  ['attack-path', 'Attack-path analyzer', sh('node --test labs/attack-path/tests/analyzer.test.js'), []],
  ['runtime', 'Layered runtime protection over real HTTP', sh('node --test labs/runtime-protection/layers.test.js'), []],
  ['detection', 'Detection chain failure injection', sh('cd labs/detection-pipeline && python3 -B -m unittest -v test_pipeline'), ['python3']],
  ['identity', 'Mutual TLS and audience-bound tokens', sh('node --test labs/service-identity/services.test.js'), ['openssl']],
  ['evidence', 'Release and host evidence states', sh('node --test labs/evidence-integrity/gate.test.js'), []],
  ['secrets', 'Secret rotation and revocation on PostgreSQL', sh('bash labs/secret-rotation/run.sh'), ['docker']],
  ['mcp', 'MCP tool authorization', sh('node --test labs/mcp-tool-authorization/tests/gateway.test.js'), []],
  ['telemetry', 'Linux host detections', sh('python3 -B labs/linux-host-telemetry/tests/test_detections.py'), ['python3']],
  ['network', 'Network segmentation with real routing and filters', sh('bash labs/network-segmentation/run.sh'), ['docker']],
  ['ssrf', 'Tool SSRF isolation', sh(`trap '${ssrf} down --volumes --remove-orphans' EXIT
${ssrf} up -d --build vulnerable secure gateway public metadata
${ssrf} run --build --rm tests
${ssrf} exec -T secure python test_egress.py`), ['docker']],
  ['bola', 'API object authorization', sh(`trap '${bola} down --volumes --remove-orphans' EXIT
${bola} run --build --rm lab`), ['docker']],
  ['rls', 'PostgreSQL row-level security', sh('sh labs/postgresql-rls/run-tests.sh'), ['docker', 'npm']],
  ['docker-lab', 'Container hardening, scanning and signing', sh('bash labs/docker-security/scripts/run-lab.sh'), ['docker']],
  ['opa', 'OPA policies', sh('bash labs/iac-policy/validate-opa.sh && bash labs/kubernetes-security/validate-rego.sh'), ['docker|opa']],
  ['kyverno', 'Kyverno admission policies', sh('bash labs/kubernetes-security/validate-kyverno.sh'), ['curl']],
  ['terraform', 'Terraform validation and mock plans', sh('bash scripts/validate-terraform.sh'), ['terraform']],
  ['cluster', 'Kubernetes live cluster (kind + Calico)', sh('bash labs/kubernetes-security/scripts/run-cluster-lab.sh'), ['docker', 'kind', 'kubectl']],
].map(([id, title, command, needs]) => ({ id, title, command, needs, slow: needs.some(n => /docker|terraform|kind|curl/.test(n)) }));

const has = tool => spawnSync('sh', ['-c', `command -v ${tool}`]).status === 0;

export function missing(suite, available = has) {
  const lacking = suite.needs.filter(need => !need.split('|').some(available));
  if (lacking.includes('docker') || (suite.needs.includes('docker') && spawnSync('docker', ['info']).status !== 0)) return 'Docker is not available';
  return lacking.length ? `missing: ${lacking.join(', ').replaceAll('|', ' or ')}` : null;
}

function execute(suite) {
  const log = path.join(out, `${suite.id}.log`);
  const stream = fs.openSync(log, 'w');
  const started = Date.now();
  return new Promise(resolve => {
    const child = spawn(suite.command[0], suite.command.slice(1), { cwd: root, stdio: ['ignore', stream, stream] });
    child.on('close', code => { fs.closeSync(stream); resolve({ status: code === 0 ? 'passed' : 'FAILED', seconds: (Date.now() - started) / 1000, log }); });
  });
}

async function main(args) {
  const only = args.includes('--only') ? args[args.indexOf('--only') + 1].split(',') : null;
  const unknown = (only ?? []).filter(id => !SUITES.some(s => s.id === id));
  if (unknown.length) { console.error(`unknown suite: ${unknown.join(', ')}`); return 2; }
  if (args.includes('--list')) { for (const s of SUITES) console.log(`${s.id.padEnd(13)}${s.title}`); return 0; }
  const chosen = SUITES.filter(s => (!only || only.includes(s.id)) && !(args.includes('--quick') && s.slow));
  fs.mkdirSync(out, { recursive: true });
  const report = [];
  for (const suite of chosen) {
    process.stdout.write(`${suite.title.padEnd(52)}`);
    const reason = missing(suite);
    const result = reason ? { status: 'SKIPPED', reason, seconds: 0 } : await execute(suite);
    console.log(`${result.status.padEnd(8)}${reason ?? `${result.seconds.toFixed(1)}s`}`);
    if (result.status === 'FAILED') console.log(fs.readFileSync(result.log, 'utf8').trimEnd().split('\n').slice(-15).map(l => `    ${l}`).join('\n'));
    report.push({ id: suite.id, title: suite.title, ...result, log: result.log && path.relative(root, result.log) });
  }
  const count = status => report.filter(r => r.status === status).length;
  const left = SUITES.length - chosen.length;
  fs.writeFileSync(path.join(out, 'report.json'), `${JSON.stringify({ finishedAt: new Date().toISOString(), suites: report, notSelected: left }, null, 2)}\n`);
  console.log(`\n${count('passed')} passed, ${count('FAILED')} failed, ${count('SKIPPED')} skipped, ${left} not selected. Logs: .artifacts/verify/`);
  return count('FAILED') ? 1 : 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exitCode = await main(process.argv.slice(2));
