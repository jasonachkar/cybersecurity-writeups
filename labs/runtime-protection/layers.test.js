'use strict';
const test = require('node:test');
const assert = require('node:assert');
const http = require('node:http');

const listen = server => new Promise(done => server.listen(0, '127.0.0.1', () => done(server.address().port)));

async function stack(t, edgeOptions = {}, appOptions = {}) {
  const { createApp, createEdge } = await import('./layers.mjs');
  const log = [], events = [];
  const app = createApp(appOptions, events);
  const appPort = await listen(app);
  const edge = createEdge({ upstream: { host: '127.0.0.1', port: appPort }, ...edgeOptions }, log);
  const edgePort = await listen(edge);
  t.after(() => { app.close(); edge.close(); });
  const send = (port, path, { body, headers } = {}) => new Promise((resolve, reject) => {
    const req = http.request({ host: '127.0.0.1', port, path, method: body ? 'POST' : 'GET', headers }, res => {
      let text = '';
      res.on('data', c => { text += c; });
      res.on('end', () => resolve({ status: res.statusCode, text }));
    });
    req.on('error', reject);
    req.end(body);
  });
  return { log, events, viaEdge: (p, o) => send(edgePort, p, o), direct: (p, o) => send(appPort, p, o) };
}

const ATTACK = encodeURIComponent('1 UNION SELECT secret');

test('count mode records a match and changes nothing', async t => {
  const s = await stack(t, { mode: 'count' }, { guard: false });
  assert.equal((await s.viaEdge(`/search?q=${ATTACK}`)).status, 200);
  assert.deepEqual(s.log.map(e => e.action), ['counted']);
});

test('block mode stops the plain payload and leaves legitimate traffic alone', async t => {
  const s = await stack(t, { mode: 'block' });
  assert.equal((await s.viaEdge(`/search?q=${ATTACK}`)).status, 403);
  assert.equal((await s.viaEdge('/search?q=union+members')).status, 200);
});

test('parser differential: double encoding passes the edge and reaches the application as the attack', async t => {
  const s = await stack(t, { mode: 'block' }, { guard: false });
  const result = await s.viaEdge(`/search?q=${encodeURIComponent(ATTACK)}`);
  assert.equal(result.status, 200);
  assert.match(result.text, /UNION SELECT/);
});

test('parser differential: duplicate parameters are read differently', async t => {
  const s = await stack(t, { mode: 'block' }, { guard: false });
  const result = await s.viaEdge(`/search?q=safe&q=${ATTACK}`);
  assert.equal(result.status, 200);
  assert.match(result.text, /UNION SELECT/);
});

test('the inspection size limit is a bypass unless oversize requests are refused', async t => {
  const body = `${'a'.repeat(2000)} union select secret`;
  const open = await stack(t, { mode: 'block' }, { guard: false });
  assert.equal((await open.viaEdge('/search', { body })).status, 200);
  const closed = await stack(t, { mode: 'block', oversize: 'block' }, { guard: false });
  assert.equal((await closed.viaEdge('/search', { body })).status, 403);
});

test('an alternate ingress never passes through the edge', async t => {
  const s = await stack(t, { mode: 'block' }, { guard: false });
  assert.equal((await s.direct(`/search?q=${ATTACK}`)).status, 200);
  assert.equal(s.log.length, 0);
});

test('an in-process guard sees the decoded sink argument that the edge missed', async t => {
  const s = await stack(t, { mode: 'block' });
  assert.equal((await s.viaEdge(`/search?q=${encodeURIComponent(ATTACK)}`)).status, 500);
  assert.equal((await s.direct(`/search?q=${ATTACK}`)).status, 500);
  assert.equal(s.events.length, 2);
});

test('the in-process guard does not cover an uninstrumented path', async t => {
  const s = await stack(t);
  assert.equal((await s.direct(`/legacy?q=${ATTACK}`)).status, 200);
  assert.equal(s.events.length, 0);
});

test('neither layer is authorization: a clean cross-tenant request is only stopped by the application check', async t => {
  const s = await stack(t, { mode: 'block' });
  const headers = { 'x-tenant': 'tenant-a' };
  assert.deepEqual(await s.viaEdge('/invoice?id=inv-b&enforce=off', { headers }), { status: 200, text: 'tenant-b' });
  assert.equal((await s.viaEdge('/invoice?id=inv-b', { headers })).status, 404);
  assert.equal(s.log.length + s.events.length, 0);
});
