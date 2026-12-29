// Adds legacy heading anchors, checks every internal link and writes the artifact manifest
// that the gh-pages publication step requires.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dist = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../dist');
const files = fs.readdirSync(dist, { recursive: true }).map(String).filter(name => fs.statSync(path.join(dist, name)).isFile()).sort();
const html = files.filter(name => name.endsWith('.html'));
const text = html => html.replace(/<[^>]+>/g, '').replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16))).replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n)).replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"');
// The slugs published by the previous generator, so shared deep links keep working.
const legacySlug = value => value.normalize('NFKD').replace(/[^\x00-\x7f]/g, '').replace(/[^\w\s-]/g, '').trim().toLowerCase().replace(/[-\s]+/g, '-');

const ids = new Map();
for (const name of html) {
  const file = path.join(dist, name);
  let page = fs.readFileSync(file, 'utf8');
  const taken = new Set([...page.matchAll(/\sid="([^"]+)"/g)].map(match => match[1]));
  page = page.replace(/<h([2-4]) id="([^"]+)">([\s\S]*?)<\/h\1>/g, (whole, level, id, inner) => {
    const legacy = legacySlug(text(inner));
    if (!legacy || legacy === id || taken.has(legacy)) return whole;
    taken.add(legacy);
    return `<span id="${legacy}"></span>${whole}`;
  });
  fs.writeFileSync(file, page);
  ids.set(name, taken);
}

const broken = [];
for (const name of html) {
  const page = fs.readFileSync(path.join(dist, name), 'utf8').replace(/<script[\s\S]*?<\/script>|<pre[\s\S]*?<\/pre>/g, '');
  const base = new URL(name.replace(/index\.html$/, ''), 'https://site.invalid/');
  for (const [, raw] of page.matchAll(/<(?:a|img)\s[^>]*?(?:href|src)="([^"]*)"/g)) {
    const url = new URL(raw.replace(/&amp;/g, '&'), base);
    if (url.host !== 'site.invalid') continue;
    let target = decodeURIComponent(url.pathname).slice(1);
    if (!target || target.endsWith('/')) target += 'index.html';
    if (!fs.existsSync(path.join(dist, target))) broken.push(`${name}: ${raw}`);
    else if (url.hash.length > 1 && ids.has(target) && !ids.get(target).has(decodeURIComponent(url.hash.slice(1)))) broken.push(`${name}: ${raw} (missing anchor)`);
  }
}
if (broken.length) throw new Error(`Broken internal links:\n${broken.join('\n')}`);

for (const required of ['index.html', 'CNAME', '.nojekyll', '404.html', 'content-status.json']) {
  if (!fs.existsSync(path.join(dist, required))) throw new Error(`Build is missing ${required}`);
}
const artifacts = fs.readdirSync(dist, { recursive: true }).map(String).filter(name => fs.statSync(path.join(dist, name)).isFile() && name !== 'docs-build-manifest.json').sort()
  .map(name => ({ path: name, sha256: crypto.createHash('sha256').update(fs.readFileSync(path.join(dist, name))).digest('hex') }));
fs.writeFileSync(path.join(dist, 'docs-build-manifest.json'), `${JSON.stringify({ schemaVersion: 2, canonicalBranch: 'main', artifacts }, null, 2)}\n`);
console.log(`Checked ${html.length} pages; manifest lists ${artifacts.length} files.`);
