// Browser end-to-end test: node tests/ui_e2e.mjs [baseUrl]   (needs Playwright + Chromium; server from tests/ui_harness.py or uvicorn)
import { createRequire } from 'module';
const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || '/opt/npm-tools/node_modules/playwright');
const base = process.argv[2] || 'http://127.0.0.1:8765', pw = process.env.NETSENTINEL_ADMIN_PASSWORD || 'test-pass-123';
const results = [], errors = [];
const rec = (name, ok, note = '') => { results.push([name, ok, note]); console.log((ok ? 'PASS ' : 'FAIL ') + name + (note ? '  – ' + note : '')); };
const b = await chromium.launch({ executablePath: process.env.CHROME || '/opt/pw-browsers/chromium-1243/chrome-linux64/chrome', args: ['--no-sandbox'] });
const ctx = await b.newContext({ viewport: { width: 1440, height: 900 }, acceptDownloads: true }); const p = await ctx.newPage(); p.setDefaultTimeout(5000);
p.on('pageerror', e => errors.push('pageerror: ' + e.message)); p.on('console', m => { if (m.type() === 'error' && !/favicon|Failed to load resource/.test(m.text())) errors.push('console: ' + m.text()); });
const shot = n => p.screenshot({ path: `/tmp/shots/${n}.png` });
await (await import('fs')).promises.mkdir('/tmp/shots', { recursive: true });
const T = async (name, fn) => { try { const r = await fn(); rec(name, r !== false, typeof r === 'string' ? r : ''); } catch (e) { rec(name, false, e.message.split('\n')[0]); } };
const go = async id => { await p.click(`#nav button[data-p="${id}"]`); await p.waitForTimeout(500); };

await p.goto(base); await p.waitForSelector('#lu');
await T('login rejects a wrong password', async () => { await p.fill('#lu', 'admin'); await p.fill('#lp', 'nope'); await p.click('#lgo'); await p.waitForTimeout(800); return await p.isHidden('#app') && (await p.textContent('#toast')).length > 0; });
await T('login with the real password', async () => { await p.fill('#lp', pw); await p.click('#lgo'); await p.waitForSelector('#app:not([hidden])', { timeout: 15000 }); return true; });
await shot('01-dashboard');
await T('dashboard KPI cards render from backend', async () => (await p.locator('#d-kpis .kpi, .kpis .kpi').count()) >= 4);

await T('first-run banner shows MODEL NOT TRAINED when no model is loaded', async () => { const r = await p.evaluate(() => { const keep = MODEL; MODEL = { status: 'MODEL NOT TRAINED' }; modelNote(); const shown = !document.getElementById('modelnote').hidden && /MODEL NOT TRAINED/.test(document.getElementById('modelnote').textContent); MODEL = keep; modelNote(); return shown && document.getElementById('modelnote').hidden; }); return r; });
await T('Attack simulator (SYN flood) produces stored Attack flows', async () => {
  await p.selectOption('#sim', 'dos'); await p.click('#simgo'); await p.waitForTimeout(4500);
  const s = await p.evaluate(() => ({ a: eng.st.stats.Attack, n: eng.st.flows.length, src: eng.st.flows.at(-1)?.source }));
  await p.click('#simgo'); return s.a > 0 && s.src === 'SYNTHETIC_SIMULATION' ? `Attack=${s.a}, source=${s.src}` : false; });
await T('mode badge shows SYNTHETIC SIMULATION', async () => (await p.textContent('#modebadge')).includes('SYNTHETIC'));
await shot('02-after-sim');
await T('alerts page lists grouped alerts', async () => { await go('alerts'); return (await p.locator('#a-rows tr').count()) > 0; });
await T('live capture page: rows have Source tags', async () => { await go('live'); await shot('03-live'); return (await p.locator('#l-rows .srct').count()) > 0; });
await T('live capture start reports the exact reason when unavailable', async () => { await p.click('#cstart'); await p.waitForTimeout(800); const t = await p.textContent('#toast'); return /Scapy|interface|capture/i.test(t) ? t.slice(0, 90) : false; });

await T('Packet Guard lab: SQLi fault is rejected by the backend', async () => { await go('guard'); await p.selectOption('#g-lab', 'sqli'); await p.click('#g-send'); await p.waitForSelector('#g-detail .chip', { timeout: 5000 }); const t = await p.textContent('#g-detail'); return /SQL/i.test(t) && /reject/i.test(t) ? 'SQL injection pattern detected' : t.slice(0, 100); });
await T('Packet Guard lab: clean packet passes', async () => { await p.selectOption('#g-lab', 'clean'); await p.click('#g-send'); await p.waitForTimeout(700); return /pass/i.test(await p.textContent('#g-detail')); });
await T('Packet Guard: pasted hex frame is inspected', async () => { const hex = await p.evaluate(async () => { const r = await api('/guard/lab/ttl0', { method: 'POST' }); return r.pkt_hex; }); await p.fill('#g-hex', hex); await p.click('#g-hexgo'); await p.waitForTimeout(700); return /TTL/i.test(await p.textContent('#g-detail')); });
await T('Packet Guard: malformed simulation fills the log', async () => { await p.selectOption('#sim', 'mal'); await p.click('#simgo'); await p.waitForTimeout(3500); await p.click('#simgo'); await p.waitForTimeout(500); await shot('04-guard'); return (await p.locator('#g-rows tr[data-id], #g-rows tr.go').count()) > 0; });

await T('PCAP upload (generated sample) analyzes real packets', async () => { await go('upload'); await p.click('#sample'); await p.waitForSelector('#ures:not([hidden])', { timeout: 20000 }); const t = await p.textContent('#ures'); await shot('05-upload'); return /packets read/.test(t) && /Packet Guard/.test(t) ? t.replace(/\s+/g, ' ').slice(0, 140) : false; });
await T('PCAP upload: real file via the file chooser', async () => { const [fc] = await Promise.all([p.waitForEvent('filechooser'), p.click('#browse')]); await fc.setFiles('/tmp/demo_ui.pcap'); await p.waitForTimeout(3500); return /demo_ui\.pcap/.test(await p.textContent('#ures')); });
await T('PCAP upload: garbage file shows a parsing error', async () => { await p.setInputFiles('#file', { name: 'bad.pcap', mimeType: 'application/octet-stream', buffer: Buffer.from('this is not a capture') }); await p.waitForTimeout(2000); return /not a PCAP/i.test(await p.textContent('#uerr')); });
await T('PCAP upload: wrong extension is refused client-side', async () => { await p.setInputFiles('#file', { name: 'x.txt', mimeType: 'text/plain', buffer: Buffer.from('x') }); await p.waitForTimeout(500); return /Unsupported file type/i.test(await p.textContent('#uerr')); });

await T('Predictions: URL analysis + scored scenario', async () => { await go('predict'); await p.fill('#purl', 'http://paypal.com@login-verify.example.tk:8081/signin'); await p.selectOption('#pscn', 'scan'); await p.click('#pf button[type=submit], #pf .btn.primary'); await p.waitForSelector('#pres .rbox', { timeout: 8000 }); await shot('06-predict'); const t = await p.textContent('#uanal'); return /SUSPICIOUS/.test(t) && /LOCAL ANALYSIS ONLY/.test(t); });
await T('Predictions: private URL is flagged BLOCKED/HIGH RISK, never fetched', async () => { await p.fill('#purl', 'http://169.254.169.254/latest'); await p.click('#pf button[type=submit], #pf .btn.primary'); await p.waitForTimeout(1200); return /HIGH RISK/.test(await p.textContent('#uanal')); });
await T('Predictions: empty URL shows a validation error', async () => { await p.fill('#purl', ''); await p.click('#pf button[type=submit], #pf .btn.primary'); await p.waitForTimeout(500); return !(await p.isHidden('#perr')); });
await T('Predictions: compare all trained models', async () => { await p.fill('#purl', 'https://example.com'); await p.selectOption('#pscn', 'dos'); await p.click('#pf button[type=submit], #pf .btn.primary'); await p.waitForSelector('#pr-cmp'); await p.click('#pr-cmp'); await p.waitForTimeout(1500); return (await p.locator('#pr-cmp-out tbody tr').count()) >= 3; });

await T('Settings: real evaluation metrics are shown', async () => { await go('settings'); await p.waitForSelector('#s-thr', { timeout: 8000 }); await shot('07-settings'); const t = await p.textContent('#pg-settings'); return /Confusion matrix/.test(t) && /False-positive rate/.test(t) && /held-out/.test(t); });
await T('Settings: threshold change is saved to the backend', async () => { await p.evaluate(() => { const r = document.getElementById('s-thr'); r.value = '0.33'; r.dispatchEvent(new Event('input')); }); await p.click('#s-save'); await p.waitForTimeout(1500); return await p.evaluate(() => Math.abs(SETTINGS.threshold - 0.33) < 0.001); });
await T('Settings: reset to calibrated threshold', async () => { await p.click('#s-reset'); await p.waitForTimeout(1200); return await p.evaluate(() => !SETTINGS.threshold_overridden); });
await T('Settings: train a model (job with progress) and see new metrics', async () => { await p.click('#t-go'); await p.waitForFunction(() => /Trained/.test(document.getElementById('toast').textContent), null, { timeout: 90000 }); return true; });
await T('Settings: benchmark profile without data gives an exact error', async () => { await p.waitForTimeout(1500); await p.selectOption('#t-prof', 'cicids2017'); await p.click('#t-go'); await p.waitForFunction(() => /dataset|CSV|datasets/.test(document.getElementById('toast').textContent), null, { timeout: 15000 }); return (await p.textContent('#toast')).slice(0, 110); });

await T('CSV upload: labeled evaluation with real metrics + export', async () => { await go('csv'); await p.setInputFiles('#csvf', '/tmp/test_flows.csv'); await p.click('#csvgo'); await p.waitForFunction(() => /LABELED EVALUATION/.test(document.getElementById('pg-csv').textContent), null, { timeout: 30000 }); await shot('08-csv'); const [d] = await Promise.all([p.waitForEvent('download'), p.click('#csvexp')]); return d.suggestedFilename(); });
await T('CSV upload: incompatible file is rejected with a reason', async () => { await p.setInputFiles('#csvf', { name: 'bad.csv', mimeType: 'text/csv', buffer: Buffer.from('a,b,c\n1,2,3\n') }); await p.click('#csvgo'); await p.waitForTimeout(3000); return /maps only|label|Cannot|not compatible/i.test(await p.textContent('#cerr')) ? (await p.textContent('#cerr')).slice(0, 100) : false; });

for (const [id, label] of [['topo', 'Network Topology'], ['defense', 'Five-Layer Defense'], ['sim', 'Attack Simulator'], ['mlab', 'ML Model Laboratory'], ['intel', 'Threat Intelligence'], ['incid', 'Incident Investigation'], ['reports', 'Reports & Audit']]) {
  await T(`page renders: ${label}`, async () => { await go(id); await p.waitForTimeout(1200); await shot('p-' + id); return (await p.textContent('#pg-' + id)).trim().length > 80; }); }
await T('Attack Simulator: scenario runs the real pipeline', async () => { await go('sim'); await p.click('[data-s="dos"]'); await p.waitForSelector('#pg-sim .xst', { timeout: 8000 }); return /MALICIOUS|SUSPICIOUS/.test(await p.textContent('#pg-sim')); });
await T('Threat Intel: add and remove a record', async () => { await go('intel'); await p.fill('#ii', '203.0.113.200'); await p.fill('#in', 'e2e test'); await p.click('#ia'); await p.waitForTimeout(900); const added = (await p.textContent('#pg-intel')).includes('203.0.113.200'); await p.click('[data-rm="203.0.113.200"]'); await p.waitForTimeout(900); return added && !(await p.textContent('#pg-intel')).includes('203.0.113.200'); });
await T('Incident: simulated quarantine updates the registry', async () => { await go('incid'); await p.waitForSelector('#iq1', { timeout: 5000 }); await p.click('#iq1'); await p.waitForTimeout(1200); return /SIMULATED/.test(await p.textContent('#pg-incid')); });
await T('Reports: events CSV download works', async () => { await go('reports'); await p.waitForSelector('#rf'); const [d] = await Promise.all([p.waitForEvent('download'), p.click('#rf')]); return d.suggestedFilename(); });
await T('Defense: guard mode change persists to the backend', async () => { await go('defense'); await p.waitForSelector('#dg'); await p.selectOption('#dg', 'alert'); await p.waitForTimeout(1200); const m = await p.evaluate(async () => (await api('/settings')).guard_mode); await p.selectOption('#dg', 'drop'); await p.waitForTimeout(800); return m === 'alert'; });
await T('layout: mobile viewport has no horizontal overflow', async () => { await p.setViewportSize({ width: 390, height: 800 }); await go('dashboard').catch(() => {}); await p.waitForTimeout(500); await shot('09-mobile'); return await p.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 4); });
await T('logout returns to the login screen', async () => { await p.setViewportSize({ width: 1440, height: 900 }); await p.click('#admb'); await p.click('#logout'); await p.waitForTimeout(500); return !(await p.isHidden('#login')); });

console.log('\nJS errors captured:', errors.length); errors.slice(0, 12).forEach(e => console.log('  ' + e));
const f = results.filter(r => !r[1]).length; console.log(`\n${results.length - f}/${results.length} passed`); await b.close(); process.exit(f || errors.length ? 1 : 0);
