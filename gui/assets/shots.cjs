const { chromium } = require('/tmp/node_modules/playwright/index.js');
const path = require('path');

const OUT = process.argv[2] || '/home/claude/stegtool/docs';
const URL = 'http://localhost:4321';

// Mock Tauri v2 IPC so the real UI renders with realistic data.
const initScript = `
window.__TAURI_INTERNALS__ = {
  transformCallback: (cb) => { const id = Math.floor(Math.random()*1e9); window['_cb'+id]=cb; return id; },
  invoke: async (cmd, args) => {
    const a = args || {};
    switch (cmd) {
      case 'history_exists': return false;                 // first run → "set a password"
      case 'history_unlock': return true;
      case 'history_add': return null;
      case 'history_list': return [
        { id: 'UMB1-7QF3-K2P9-M4XD-8VNA-R6YT-2WZC', created_at: 1765625400 },
        { id: 'UMB1-ZB4H-9LMN-3PKR-TD62-WQ5S-XA80', created_at: 1765012800 },
        { id: 'UMB1-K39D-PX7V-N2WB-5FHT-QC4L-ME61', created_at: 1764320100 },
        { id: 'UMB1-A1C8-GT5R-9JWE-H3MP-24DK-LZ7Q', created_at: 1763544600 },
      ];
      case 'folder_scheme': return 'content-scatter';
      case 'suggested_folder': return '/Users/you/Documents';
      case 'vault_create': return 'Created 3 keys and sealed them in vault.umbra.';
      case 'vault_hide': return 'UMB1-7QF3-K2P9-M4XD-8VNA-R6YT-2WZC';
      case 'vault_reveal': return 'Recovered secret.pdf (142 KB).';
      case 'scan': return { target: a.path || '/Users/you/Desktop/album', findings: [
        { location: '/Users/you/Desktop/album/cover.png', carrier: 'content-scatter', severity: 'High', detail: 'umbra scatter marker (UMBRASC1) found after image data — 4 chunks' },
        { location: '/Users/you/Desktop/album/notes.pdf', carrier: 'pdf', severity: 'High', detail: 'umbra PDF incremental-update object detected' },
        { location: '/Users/you/Desktop/album/archive.zip', carrier: 'eof-append', severity: 'Medium', detail: 'data appended after the ZIP logical end (entropy 7.98 — likely encrypted)' },
        { location: '/Users/you/Desktop/album/readme.txt', carrier: 'unicode', severity: 'Medium', detail: 'zero-width characters interleaved in text (312 chars)' },
        { location: '/Users/you/Desktop/album/', carrier: 'timestamps', severity: 'Low', detail: 'sub-millisecond mtime clustering across 18 files' },
      ] };
      // dialog plugin
      case 'plugin:dialog|open': return (a.options && a.options.directory) ? '/Users/you/Desktop/album' : '/Users/you/Desktop/secret.pdf';
      case 'plugin:dialog|save': return '/Users/you/Keys/vault.umbra';
      default: return null;
    }
  }
};
`;

async function fillByPlaceholder(page, ph, val) {
  const el = page.locator('input[placeholder="' + ph + '"]').first();
  if (await el.count()) { await el.fill(val); await page.waitForTimeout(80); return true; }
  return false;
}

(async () => {
  const b = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox', '--force-device-scale-factor=1'] });
  const page = await b.newPage({ viewport: { width: 1180, height: 820 }, deviceScaleFactor: 2 });
  await page.addInitScript(initScript);

  // 1) Lock screen (first run)
  await page.goto(URL, { waitUntil: 'networkidle' });
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(OUT, 'umbra_lock.png') });

  // Unlock
  await fillByPlaceholder(page, 'create a password (min 6 chars)', 'trace-no-one');
  await page.getByRole('button', { name: /set password/i }).click();
  await page.waitForTimeout(700);

  // 2) How-to / overview (shows new brand)
  await page.screenshot({ path: path.join(OUT, 'umbra_howto.png') });

  // 3) Hide view — fill + produce a result
  await page.locator('.nav', { hasText: 'Hide' }).click();
  await page.waitForTimeout(250);
  await fillByPlaceholder(page, 'choose the file to hide…', '/Users/you/Desktop/secret.pdf');
  await page.locator('button.browse', { hasText: 'Folder' }).click();   // dest → folder
  await page.waitForTimeout(150);
  await fillByPlaceholder(page, 'choose your vault.umbra…', '/Users/you/Keys/vault.umbra');
  await fillByPlaceholder(page, 'unlocks your 3 keys', 'master-passphrase');
  await page.getByRole('button', { name: /^hide file/i }).click();
  await page.waitForTimeout(600);
  await page.screenshot({ path: path.join(OUT, 'umbra_hide.png') });

  // 4) History view (wait out the "Hidden" toast first)
  await page.locator('.nav', { hasText: 'History' }).click();
  await page.waitForTimeout(3600);
  await page.screenshot({ path: path.join(OUT, 'umbra_history.png') });

  // 5) Scan view — fill + findings
  await page.locator('.nav', { hasText: 'Scan' }).click();
  await page.waitForTimeout(250);
  await fillByPlaceholder(page, 'choose a file or folder…', '/Users/you/Desktop/album');
  await page.getByRole('button', { name: /^scan$/i }).click();
  await page.waitForTimeout(500);
  await page.screenshot({ path: path.join(OUT, 'umbra_scan.png') });

  await b.close();
  console.log('shots done');
})().catch(e => { console.error(e); process.exit(1); });
