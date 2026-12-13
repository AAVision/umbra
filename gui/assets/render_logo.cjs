const { chromium } = require('/tmp/node_modules/playwright/index.js');
const fs = require('fs');
const path = require('path');

// Render an SVG string to a transparent PNG at a given pixel size.
async function renderSvg(page, svg, size, outPath, bg) {
  const html = `<!doctype html><html><head><meta charset="utf-8"><style>
    html,body{margin:0;padding:0;background:${bg || 'transparent'}}
    #w{width:${size}px;height:${size}px}
    svg{width:100%;height:100%;display:block}
  </style></head><body><div id="w">${svg}</div></body></html>`;
  await page.setViewportSize({ width: size, height: size });
  await page.goto('data:text/html;base64,' + Buffer.from(html).toString('base64'));
  await page.waitForTimeout(120);
  const el = await page.$('#w');
  await el.screenshot({ path: outPath, omitBackground: !bg });
}

// Horizontal wordmark lockup: mark + "umbra" + tagline, rendered as HTML.
async function renderLockup(page, svg, outPath, opts) {
  const { w, h, scale, markSize, title, tagline, titleSize, tagSize } = opts;
  const html = `<!doctype html><html><head><meta charset="utf-8"><style>
    html,body{margin:0;padding:0;background:transparent}
    #w{width:${w}px;height:${h}px;display:flex;align-items:center;gap:${Math.round(markSize*0.32)}px;
       font-family:ui-monospace,"SFMono-Regular","JetBrains Mono",Menlo,monospace}
    .mk{width:${markSize}px;height:${markSize}px;flex:0 0 auto}
    .mk svg{width:100%;height:100%;display:block}
    .tx{display:flex;flex-direction:column;justify-content:center;line-height:1}
    .ti{font-size:${titleSize}px;font-weight:800;letter-spacing:${Math.round(titleSize*0.06)}px;
        background:linear-gradient(135deg,#8bffc6,#2bff88 45%,#0bbf63);
        -webkit-background-clip:text;background-clip:text;color:transparent}
    .tg{font-size:${tagSize}px;letter-spacing:${Math.round(tagSize*0.12)}px;color:#6fae82;margin-top:${Math.round(tagSize*0.5)}px;text-transform:uppercase}
  </style></head><body>
    <div id="w"><div class="mk">${svg}</div><div class="tx"><div class="ti">${title}</div>${tagline?`<div class="tg">${tagline}</div>`:''}</div></div>
  </body></html>`;
  await page.setViewportSize({ width: w * (scale||1), height: h * (scale||1) });
  await page.goto('data:text/html;base64,' + Buffer.from(html).toString('base64'));
  await page.waitForTimeout(120);
  const el = await page.$('#w');
  await el.screenshot({ path: outPath, omitBackground: true });
}

(async () => {
  const dir = __dirname;
  const svg = fs.readFileSync(path.join(dir, 'logo_mark.svg'), 'utf8');
  const out = process.argv[2] || dir;
  fs.mkdirSync(out, { recursive: true });

  const b = await chromium.launch({ executablePath: '/usr/bin/google-chrome', args: ['--no-sandbox', '--force-device-scale-factor=1'] });
  const page = await b.newPage({ deviceScaleFactor: 2 });

  // transparent mark PNGs
  await renderSvg(page, svg, 512, path.join(out, 'umbra_logo.png'));
  await renderSvg(page, svg, 1024, path.join(out, 'umbra_logo@1024.png'));

  // app icon with dark rounded-square background + subtle radial glow
  const iconBgSvg = svg
    .replace('</defs>',
      '<radialGradient id="bgglow" cx="50%" cy="46%" r="60%"><stop offset="0" stop-color="#0c2516"/><stop offset="100%" stop-color="#05080a"/></radialGradient></defs>')
    .replace('<!-- ring of light',
      '<rect x="0" y="0" width="220" height="220" fill="url(#bgglow)"/>\n  <!-- ring of light');
  await renderSvg(page, iconBgSvg, 1024, path.join(out, 'app_icon_1024.png'), '#05080a');

  // horizontal wordmark lockup for the README hero
  await renderLockup(page, svg, path.join(out, 'umbra_wordmark.png'), {
    w: 540, h: 170, markSize: 150, title: 'umbra', tagline: 'hidden in the gaps',
    titleSize: 86, tagSize: 15,
  });

  await b.close();
  console.log('rendered');
})();
