// Builds the static hosted demo into site/: the same UI, with the in-browser demo backend switched on.
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = join(root, 'site');
rmSync(join(out, 'static'), { recursive: true, force: true });
mkdirSync(out, { recursive: true });
cpSync(join(root, 'static'), join(out, 'static'), { recursive: true });
const html = readFileSync(join(root, 'templates', 'index.html'), 'utf8');
const flag = '<script>window.NS_DEMO=true</script>\n<script src="/static/js/demo.js">';
if (!html.includes('<script src="/static/js/demo.js">')) throw new Error('demo.js script tag not found in templates/index.html');
writeFileSync(join(out, 'index.html'), html.replace('<script src="/static/js/demo.js">', flag));
console.log('Built hosted demo in site/');
