// A backend that requires BOTH planes: a client certificate for the workload and an audience-bound token for the user.
import crypto from 'node:crypto';
import https from 'node:https';

const b64 = value => Buffer.from(JSON.stringify(value)).toString('base64url');

export function mint(claims, privateKey, header = { alg: 'EdDSA' }) {
  const body = `${b64(header)}.${b64(claims)}`;
  return `${body}.${header.alg === 'none' ? '' : crypto.sign(null, Buffer.from(body), privateKey).toString('base64url')}`;
}

export function verify(token, { publicKey, issuer, audience, now = Math.floor(Date.now() / 1000) }) {
  const parts = (token ?? '').split('.');
  if (parts.length !== 3) return null;
  try {
    const [header, claims] = parts.slice(0, 2).map(p => JSON.parse(Buffer.from(p, 'base64url')));
    // The verifier picks the algorithm and key; the token never does.
    if (header.alg !== 'EdDSA') return null;
    if (!crypto.verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), publicKey, Buffer.from(parts[2], 'base64url'))) return null;
    if (claims.iss !== issuer || claims.aud !== audience) return null;
    if (!(claims.exp > now) || (claims.nbf ?? 0) > now) return null;
    return claims;
  } catch { return null; }
}

export function createBackend({ tls, publicKey, issuer, audience, allowedWorkloads }) {
  const invoices = { 'inv-a': 'tenant-a', 'inv-b': 'tenant-b' };
  return https.createServer({ ...tls, requestCert: true, rejectUnauthorized: true }, (req, res) => {
    const workload = req.socket.getPeerCertificate().subject?.CN;
    const reply = (status, text) => res.writeHead(status).end(text);
    if (!allowedWorkloads.includes(workload)) return reply(403, 'workload not allowed');
    // Identity headers from the caller are never read.
    const user = verify(req.headers.authorization?.replace(/^Bearer /, ''), { publicKey, issuer, audience });
    if (!user) return reply(401, 'no valid user token');
    const owner = invoices[new URL(req.url, 'https://backend').pathname.slice(1)];
    if (owner !== user.tenant) return reply(404, 'not found');
    return reply(200, owner);
  });
}
