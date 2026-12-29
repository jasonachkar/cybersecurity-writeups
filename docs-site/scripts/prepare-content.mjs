// Generates Starlight content from the canonical Markdown at the repository root.
// Wording is copied as is: only links, diagram fences and the leading H1 are adapted
// to the site. Every route matches the previously published URL.
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const root = path.resolve(site, '..');
const YAML = require(path.join(root, 'node_modules/yaml'));
const { buildCatalog } = require(path.join(root, 'scripts/docs-catalog-lib.js'));

const MOUNTS = ['appsec', 'cloud-security', 'ai-security', 'linux-security', 'devsecops', 'threat-intel', 'docs', 'labs', 'research-methodology', 'vulnerability-research', 'publishing']
  .map(name => [name, name]).concat([['site-pages', '']]);
const SKIP = new Set(['node_modules', '.venv', '.terraform', '__pycache__']);
const ASSETS = /\.(py|js|json|ya?ml|sh|ps1|sql|tf|hcl|txt|kql|go|mod|svg|png|jpe?g|gif|webp)$|(^|\/)Dockerfile$/;
const REPO = 'https://github.com/jasonachkar/cybersecurity-writeups';

const out = path.join(site, 'src/content/docs');
const publicFiles = path.join(site, 'public');
fs.rmSync(out, { recursive: true, force: true });
for (const [, dest] of MOUNTS) if (dest) fs.rmSync(path.join(publicFiles, dest), { recursive: true, force: true });

function* walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (SKIP.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(full);
    else if (entry.isFile()) yield full;
  }
}

const pages = new Map(); // virtual path -> source file
const assets = new Set();
for (const [source, dest] of MOUNTS) {
  for (const file of walk(path.join(root, source))) {
    const virtual = path.posix.join(dest, path.relative(path.join(root, source), file).split(path.sep).join('/'));
    if (file.endsWith('.md')) pages.set(virtual, file);
    else if (ASSETS.test(virtual)) {
      assets.add(virtual);
      fs.mkdirSync(path.dirname(path.join(publicFiles, virtual)), { recursive: true });
      fs.copyFileSync(file, path.join(publicFiles, virtual));
    }
  }
}

const slugFor = virtual => virtual.replace(/(^|\/)(index|README)\.md$/, '').replace(/\.md$/, '');
const urlFor = virtual => (slugFor(virtual) ? `/${slugFor(virtual)}/` : '/');

function rewriteTarget(target, from) {
  if (/^([a-z][a-z0-9+.-]*:|#|\/)/i.test(target)) return target;
  const [, file, suffix = ''] = target.match(/^([^#?]*)([#?].*)?$/);
  if (!file) return target;
  const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(from), file)).replace(/\/$/, '');
  for (const candidate of [resolved, `${resolved}/index.md`, `${resolved}/README.md`]) {
    if (pages.has(candidate)) return urlFor(candidate) + suffix;
  }
  if (assets.has(resolved)) return `/${resolved}${suffix}`;
  const repoPath = path.posix.normalize(path.posix.join(path.posix.dirname(path.relative(root, pages.get(from))), file));
  if (!repoPath.startsWith('..') && fs.existsSync(path.join(root, repoPath))) {
    const kind = fs.statSync(path.join(root, repoPath)).isDirectory() ? 'tree' : 'blob';
    return `${REPO}/${kind}/main/${repoPath}${suffix}`;
  }
  return target;
}

const escapeHtml = value => value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function transform(body, from) {
  const output = [];
  let fence = null;
  let diagram = null;
  for (const line of body.split('\n')) {
    const marker = line.match(/^\s*(`{3,}|~{3,})/);
    if (diagram) {
      if (marker && marker[1].startsWith(diagram.fence)) {
        const source = escapeHtml(diagram.lines.join('\n')).replace(/\n/g, '&#10;');
        output.push('', `<figure class="diagram not-content" data-label="${escapeHtml(diagram.label)}"><pre class="mermaid-source">${source}</pre></figure>`, '');
        diagram = null;
      } else diagram.lines.push(line);
      continue;
    }
    if (fence) {
      if (marker && marker[1].startsWith(fence) && !line.trim().slice(marker[1].length)) fence = null;
      output.push(line);
      continue;
    }
    if (marker) {
      const mermaid = line.match(/^\s*(`{3,}|~{3,})\s*mermaid\b(.*)$/);
      if (mermaid) diagram = { fence: mermaid[1], lines: [], label: mermaid[2].match(/data-diagram-label="([^"]+)"/)?.[1] || 'Diagram' };
      else { fence = marker[1]; output.push(line); }
      continue;
    }
    let next = line
      .replace(/(\]\()([^)\s]+)((?:\s+"[^"]*")?\))/g, (_, a, target, b) => a + rewriteTarget(target, from) + b)
      .replace(/^(\[[^\]^]+\]:\s*)(\S+)/, (_, a, target) => a + rewriteTarget(target, from));
    const html = next.match(/^<(aside|div|section)\b.*\smarkdown="1"/);
    if (html) next = `${next.replace(/\s*markdown="1"/, '')}\n`;
    else if (/^<\/(aside|div|section)>\s*$/.test(next)) next = `\n${next}`;
    output.push(next);
  }
  return output.join('\n');
}

// Study notes use emojis as decoration; the words beside them already carry the meaning.
function plain(body) {
  const emoji = /(?![\u00a9\u00ae\u2122])\p{Extended_Pictographic}\uFE0F?/u.source;
  return body
    .replace(/^#{1,6} .*$/gm, line => line.replace(new RegExp(`${emoji}[ \\t]*`, 'gu'), ''))
    .replace(new RegExp(`${emoji}[ \\t]+(?=[^|\\s])`, 'gu'), '');
}

function write(slug, data, body) {
  const file = path.join(out, `${slug || 'index'}.md`);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, `---\n${YAML.stringify(data)}---\n\n${body}\n`);
}

const catalog = buildCatalog();
const lifecycle = JSON.parse(fs.readFileSync(path.join(root, 'publishing/content-status.json'), 'utf8'));
const archived = new Set(Object.entries(lifecycle).filter(([, record]) => record.status === 'archived').map(([url]) => url));
const noindex = { tag: 'meta', attrs: { name: 'robots', content: 'noindex, nofollow' } };
const written = new Set();

for (const [virtual, file] of pages) {
  const url = urlFor(virtual);
  if (url === '/' || archived.has(url)) continue; // the home page is src/pages/index.astro
  let body = fs.readFileSync(file, 'utf8').replace(/\r\n/g, '\n');
  let meta = {};
  const front = body.match(/^---\s*\n([\s\S]*?)\n---\s*\n/);
  if (front) { meta = YAML.parse(front[1]) || {}; body = body.slice(front[0].length); }
  const item = catalog.pageMap[virtual];
  if (virtual.startsWith('docs/certification-notes/')) body = plain(body);
  const heading = body.match(/^#\s+(.+?)\s*#*\s*$/m);
  const title = item?.title || heading?.[1].replace(/<img\b[^>]*>/g, '').replace(/[`*]/g, '').trim() || meta.title || path.posix.basename(slugFor(virtual));
  if (heading) body = body.replace(heading[0], '');
  if (item?.kind === 'script-category') body = body.split('\n<div id="')[0];
  const slug = slugFor(virtual);
  const data = { title, slug, editUrl: false };
  if (item?.summary || meta.summary) data.description = item?.summary || meta.summary;
  if (lifecycle[url]?.indexable === false) { data.head = [noindex]; data.pagefind = false; }
  write(slug, data, transform(body, virtual).trim());
  written.add(url);
}

for (const url of archived) {
  const title = String(lifecycle[url].title || 'Previous content').replace(/^(Old page|Archived reference): /, '');
  write(url.replace(/^\/|\/$/g, ''), { title: `Old page: ${title}`, slug: url.replace(/^\/|\/$/g, ''), editUrl: false, pagefind: false, prev: false, next: false, head: [noindex] },
    ':::caution[Archived reference]\nThis URL is retained so historical links do not break. The previous content is retired, excluded from current guidance, and must not be treated as technically current or implementation evidence.\n:::');
}

// Source files for labs and scripts are embedded at build time.
for (const item of [...catalog.labs, ...catalog.scripts]) {
  item.sourceFiles = item.sourceFiles.map(file => ({ ...file, filename: path.posix.basename(file.path),
    github: `${REPO}/blob/main/${file.path}`, raw: `https://raw.githubusercontent.com/jasonachkar/cybersecurity-writeups/main/${file.path}`,
    code: fs.readFileSync(path.join(root, file.path), 'utf8').replace(/\r\n/g, '\n').replace(/\n$/, '') }))
    .map(file => ({ ...file, lineCount: file.code.split('\n').length }));
}
for (const item of catalog.labs) catalog.pageMap[`labs/${item.id}/README.md`] = item;
const bySlug = {};
for (const [virtual, item] of Object.entries(catalog.pageMap)) {
  if (item.kind === 'script-category') item.scripts = catalog.scripts.filter(script => script.category === item.id);
  bySlug[slugFor(virtual)] = item;
}
fs.mkdirSync(path.join(site, 'src/generated'), { recursive: true });
fs.writeFileSync(path.join(site, 'src/generated/catalog.json'), JSON.stringify({ ...catalog, pageMap: undefined, bySlug }));
fs.writeFileSync(path.join(publicFiles, 'content-status.json'), JSON.stringify(lifecycle, null, 2));
console.log(`Prepared ${written.size} pages, ${archived.size} archived notices, ${assets.size} files.`);
