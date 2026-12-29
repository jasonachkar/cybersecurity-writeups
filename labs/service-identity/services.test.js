'use strict';
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');

// A throwaway CA per run; no key is ever committed.
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'svc-identity-'));
const openssl = (...args) => execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
function authority(name) {
  openssl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', `/CN=${name}`, '-keyout', `${name}.key`, '-out', `${name}.crt`);
}
function leaf(name, ca, extension) {
  openssl('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', `/CN=${name}`, '-keyout', `${name}.key`, '-out', `${name}.csr`);
  fs.writeFileSync(path.join(dir, `${name}.ext`), extension);
  openssl('x509', '-req', '-in', `${name}.csr`, '-CA', `${ca}.crt`, '-CAkey', `${ca}.key`, '-CAcreateserial', '-days', '1', '-extfile', `${name}.ext`, '-out', `${name}.crt`);
}
const read = file => fs.readFileSync(path.join(dir, file));
authority('lab-ca'); authority('other-ca');
leaf('backend', 'lab-ca', 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth');
for (const name of ['gateway', 'batch-worker']) leaf(name, 'lab-ca', 'extendedKeyUsage=clientAuth');
leaf('impostor', 'other-ca', 'extendedKeyUsage=clientAuth');

const issuerKeys = crypto.generateKeyPairSync('ed25519');
const attackerKeys = crypto.generateKeyPairSync('ed25519');
const now = Math.floor(Date.now() / 1000);
const claims = { iss: 'https://issuer.lab', aud: 'invoice-api', tenant: 'tenant-a', exp: now + 60 };
let server, port, mint;

test.before(async () => {
  const lib = await import('./services.mjs');
  mint = lib.mint;
  server = lib.createBackend({ tls: { key: read('backend.key'), cert: read('backend.crt'), ca: read('lab-ca.crt') },
    publicKey: issuerKeys.publicKey, issuer: claims.iss, audience: claims.aud, allowedWorkloads: ['gateway'] });
  await new Promise(done => server.listen(0, '127.0.0.1', done));
  port = server.address().port;
});
test.after(() => { server.close(); fs.rmSync(dir, { recursive: true, force: true }); });

function call({ as = 'gateway', token, resource = 'inv-a', headers = {} } = {}) {
  return new Promise(resolve => {
    const req = https.request({ host: '127.0.0.1', port, servername: 'localhost', path: `/${resource}`, ca: read('lab-ca.crt'), agent: false,
      ...(as && { cert: read(`${as}.crt`), key: read(`${as}.key`) }),
      headers: { ...headers, ...(token && { authorization: `Bearer ${token}` }) } }, res => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
    req.on('error', () => resolve('tls-rejected'));
    req.end();
  });
}
const good = () => mint(claims, issuerKeys.privateKey);

test('the intended workload with an intended token reads its own tenant (positive control)', async () => {
  assert.equal(await call({ token: good() }), 200);
});
test('no client certificate, or one from another CA, fails at the handshake even with a valid token', async () => {
  assert.equal(await call({ as: null, token: good() }), 'tls-rejected');
  assert.equal(await call({ as: 'impostor', token: good() }), 'tls-rejected');
});
test('a certificate from the trusted CA is authentication, not permission', async () => {
  assert.equal(await call({ as: 'batch-worker', token: good() }), 403);
});
test('a workload certificate alone carries no user identity', async () => {
  assert.equal(await call(), 401);
});
test('spoofed identity headers are ignored', async () => {
  assert.equal(await call({ headers: { 'x-user': 'admin', 'x-tenant': 'tenant-b' } }), 401);
  assert.equal(await call({ token: good(), resource: 'inv-b', headers: { 'x-tenant': 'tenant-b' } }), 404);
});
test('token substitution: wrong audience, issuer, expiry, not-before, key or algorithm', async () => {
  const bad = {
    'another service audience': mint({ ...claims, aud: 'billing-api' }, issuerKeys.privateKey),
    'other issuer': mint({ ...claims, iss: 'https://evil.lab' }, issuerKeys.privateKey),
    expired: mint({ ...claims, exp: now - 1 }, issuerKeys.privateKey),
    'not yet valid': mint({ ...claims, nbf: now + 600 }, issuerKeys.privateKey),
    'attacker signature': mint(claims, attackerKeys.privateKey),
    'alg none': mint(claims, null, { alg: 'none' }),
    garbage: 'a.b.c',
  };
  for (const [name, token] of Object.entries(bad)) assert.equal(await call({ token }), 401, name);
});
test('a valid identity is still denied another tenant\'s object', async () => {
  assert.equal(await call({ token: good(), resource: 'inv-b' }), 404);
});
