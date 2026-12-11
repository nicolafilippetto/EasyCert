// Renders assets/logo/easycert.svg into the files the portal and the agent use.
// Needs Playwright (Chromium): run from tests/e2e after `npm ci`, e.g.
//   cd tests/e2e && node ../../tools/render-logo.cjs
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const svg = fs.readFileSync(path.join(root, 'assets/logo/easycert.svg'), 'utf8');

// ICO with PNG-compressed images (supported by Windows since Vista).
function ico(pngs) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); header.writeUInt16LE(1, 2); header.writeUInt16LE(pngs.length, 4);
  const entries = []; let offset = 6 + 16 * pngs.length;
  for (const { size, data } of pngs) {
    const e = Buffer.alloc(16);
    e.writeUInt8(size >= 256 ? 0 : size, 0); e.writeUInt8(size >= 256 ? 0 : size, 1);
    e.writeUInt16LE(1, 4); e.writeUInt16LE(32, 6);
    e.writeUInt32LE(data.length, 8); e.writeUInt32LE(offset, 12);
    entries.push(e); offset += data.length;
  }
  return Buffer.concat([header, ...entries, ...pngs.map(p => p.data)]);
}

(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const render = async size => {
    await page.setViewportSize({ width: size, height: size });
    await page.setContent(`<html><body style="margin:0;background:transparent">${svg.replace('<svg ', `<svg width="${size}" height="${size}" `)}</body></html>`);
    return { size, data: await page.screenshot({ omitBackground: true, clip: { x: 0, y: 0, width: size, height: size } }) };
  };
  const out = (rel, data) => { fs.writeFileSync(path.join(root, rel), data); console.log(rel); };

  const web = 'src/EasyCert.Web/wwwroot';
  out(`${web}/favicon.svg`, svg);
  out(`${web}/favicon.ico`, ico([await render(16), await render(32), await render(48)]));
  out(`${web}/apple-touch-icon.png`, (await render(180)).data);

  const agentIcons = [];
  for (const s of [16, 20, 24, 32, 40, 48, 64, 128, 256]) agentIcons.push(await render(s));
  out('src/EasyCert.Agent/Gui/easycert.ico', ico(agentIcons));
  out('src/EasyCert.Agent/Gui/logo-64.png', agentIcons.find(i => i.size === 64).data);
  out('src/EasyCert.Agent/Gui/logo-128.png', agentIcons.find(i => i.size === 128).data);
  await browser.close();
})();
