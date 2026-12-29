// A small but real HTTP stack: an edge filter (WAF stand-in), an application, and an in-process sink guard.
// The point is not to be a good WAF. It is to show, on the wire, where each layer can and cannot decide.
import http from 'node:http';

const SIGNATURE = /union\s+select|\.\.\//i;
const BODY_LIMIT = 1024;

/** Edge filter: one URL decode, first value of a parameter, and only the first BODY_LIMIT bytes. */
export function createEdge({ upstream, mode = 'count', oversize = 'pass' }, log = []) {
  return http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const url = new URL(req.url, 'http://edge');
      const seen = [url.searchParams.get('q') ?? '', body.subarray(0, BODY_LIMIT).toString()].join('\n');
      const matched = SIGNATURE.test(seen) || (oversize === 'block' && body.length > BODY_LIMIT);
      if (matched) log.push({ path: url.pathname, action: mode === 'block' ? 'blocked' : 'counted' });
      if (matched && mode === 'block') return res.writeHead(403).end('blocked by edge');
      const forward = http.request({ ...upstream, path: req.url, method: req.method, headers: req.headers }, r => {
        res.writeHead(r.statusCode);
        r.pipe(res);
      });
      forward.end(body);
    });
  });
}

/** In-process guard: sees the final string handed to the sink, on instrumented paths only. */
export function guardedSink(value, events) {
  if (SIGNATURE.test(value)) { events.push({ sink: 'query', action: 'blocked' }); throw new Error('sink blocked'); }
  return `ran:${value}`;
}

export function createApp({ guard = true } = {}, events = []) {
  const invoices = { 'inv-a': 'tenant-a', 'inv-b': 'tenant-b' };
  return http.createServer((req, res) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      const url = new URL(req.url, 'http://app');
      const run = value => (guard ? guardedSink(value, events) : `ran:${value}`);
      try {
        if (url.pathname === '/invoice') {
          // Authorization needs application state that neither layer above or below has.
          const owner = invoices[url.searchParams.get('id')];
          if (url.searchParams.get('enforce') !== 'off' && owner !== req.headers['x-tenant']) return res.writeHead(404).end('not found');
          return res.end(owner);
        }
        // This application decodes once more than the edge and takes the LAST duplicate parameter.
        let value = url.searchParams.getAll('q').at(-1) ?? '';
        try { value = decodeURIComponent(value); } catch { return res.writeHead(400).end('bad encoding'); }
        const body = Buffer.concat(chunks).toString();
        if (url.pathname === '/legacy') return res.end(`ran:${value}${body.trim()}`); // uninstrumented path
        return res.end(run(value + body));
      } catch { return res.writeHead(500).end('rejected by application guard'); }
    });
  });
}
