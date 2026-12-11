// Portal UI test with Playwright and a virtual WebAuthn authenticator:
// first-run setup with the code from the portal's log -> create the first administrator's passkey ->
// sign out -> sign in with the passkey -> the invitation cannot be reused -> break-glass sign-in with
// the password the setup showed -> a new break-glass password from the Users page -> visit every page.
// Usage: node portal-ui.cjs <portal-url> <portal-log-file> <screenshot-dir>
// With EXPECT_CERTIFICATE=1 the certificate detail page must be reachable from the list.
const { chromium } = require('playwright');
const fs = require('fs');

const [base, logFile, shots] = process.argv.slice(2);
const expect = (cond, what) => { if (!cond) { throw new Error(`Expectation failed: ${what}`); } };
const context = () => browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 900 } });
let browser;

// SHA-1 thumbprint (upper case hex, like .NET's) of the certificate the portal serves to a new connection.
// The connection is verified against PORTAL_TRUST (PEM files: the portal's self-signed certificate and the
// test CA of the certificate chosen for it), so the portal must serve exactly one of those.
function servedThumbprint(url) {
  const { hostname, port } = new URL(url);
  const ca = (process.env.PORTAL_TRUST || '').split(',').filter(Boolean).map(f => fs.readFileSync(f));
  return new Promise((resolve, reject) => {
    const socket = require('tls').connect({ host: hostname, port: Number(port), servername: hostname, ca }, () => {
      const fp = socket.getPeerCertificate().fingerprint.replace(/:/g, '').toUpperCase();
      socket.end();
      resolve(fp);
    });
    socket.on('error', reject);
  });
}

// Clicks until the expected text shows: a click on a prerendered page, before Blazor has connected, is lost.
async function clickUntil(page, button, text) {
  for (let attempt = 0; attempt < 10; attempt++) {
    // The button can be gone already when a slow first click did work.
    await page.click(button, { timeout: 3000 }).catch(() => {});
    try {
      await page.waitForSelector(text, { timeout: 3000 });
      return;
    } catch {
      // not interactive yet
    }
  }
  throw new Error(`"${text}" never appeared after clicking ${button}`);
}

async function breakGlassSignIn(page, password) {
  await page.goto(base + 'Account/BreakGlass');
  await page.fill('#bg-user', 'breakglass');
  await page.fill('#bg-pass', password);
  await page.click('button[type=submit]');
}

(async () => {
  fs.mkdirSync(shots, { recursive: true });
  browser = await chromium.launch();
  const failures = [];
  const watch = (page, label) => {
    page.on('pageerror', e => failures.push(`${label}: ${e.message}`));
    page.on('console', m => { if (m.type() === 'error') { failures.push(`${label} console: ${m.text()}`); } });
  };

  // First run: the login page points to the setup, which needs the code from the log.
  const user = await context();
  // Like some password managers and browsers: a toJSON() without clientExtensionResults. The portal
  // must still register and sign in with such a credential.
  await user.addInitScript(() => {
    const toJSON = window.PublicKeyCredential?.prototype.toJSON;
    if (toJSON) {
      window.PublicKeyCredential.prototype.toJSON = function () {
        const json = toJSON.call(this);
        delete json.clientExtensionResults;
        return json;
      };
    }
  });
  const p = await user.newPage();
  watch(p, 'alice');
  await p.goto(base);
  await p.waitForURL(/Account\/Login/);
  await p.waitForSelector('a:has-text("first-run setup")');
  await p.screenshot({ path: `${shots}/login.png` });
  const code = (fs.readFileSync(logFile, 'utf8').match(/setup code ([A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4})/) || [])[1];
  expect(code, 'setup code in the portal log');
  await p.click('a:has-text("first-run setup")');
  await p.waitForSelector('h1:has-text("Welcome")');
  await p.screenshot({ path: `${shots}/setup.png` });
  await p.fill('#setup-code', 'AAAA-AAAA-AAAA');
  await p.fill('#setup-user', 'alice');
  await p.click('button:has-text("Create administrator")');
  await p.waitForSelector('text=Wrong setup code');
  await p.fill('#setup-code', code.toLowerCase());
  await p.fill('#setup-user', 'alice');
  await p.fill('#setup-name', 'Alice Example');
  await p.click('button:has-text("Create administrator")');
  const breakGlassPassword = (await (await p.waitForSelector('#breakglass-password')).textContent()).trim();
  expect(/^([A-Za-z2-9]{5}-){4}[A-Za-z2-9]{5}$/.test(breakGlassPassword), 'break-glass password shown once');
  await p.screenshot({ path: `${shots}/setup-done.png` });
  const link = await p.getAttribute('#continue', 'href');
  expect(link.includes('/Account/Invite?token='), 'invitation link');
  console.log('first-run setup done');

  // The first administrator, with a platform authenticator.
  const cdp = await user.newCDPSession(p);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  await p.click('#continue');
  await p.click('button:has-text("Create my passkey")');
  await p.waitForURL(base, { timeout: 20000 });
  await p.waitForSelector('h1:has-text("Dashboard")');
  console.log('passkey registered from the invitation');

  await p.click('button:has-text("Sign out")');
  const anon = await user.request.get(base, { maxRedirects: 0 });
  expect(anon.status() === 302, 'signed out');
  await p.goto(base + 'Account/Login');
  // Conditional mediation may sign in by itself with a virtual authenticator.
  if (!p.url().endsWith(new URL(base).pathname)) {
    await p.click('button:has-text("Sign in with a passkey")', { timeout: 5000 }).catch(() => {});
  }
  await p.waitForURL(base, { timeout: 20000 });
  console.log('signed in with the passkey');

  // The setup is over: no banner, no second setup.
  const after = await user.newPage();
  await after.goto(base + 'setup');
  expect((await after.textContent('h1')).includes('is set up'), 'setup closed');
  await after.close();

  const reuse = await user.newPage();
  await reuse.goto(link);
  expect((await reuse.textContent('h1')).includes('not valid'), 'invitation is single use');
  await reuse.close();

  // Break-glass with the password from the setup (a wrong one first).
  const emergency = await context();
  const bg = await emergency.newPage();
  watch(bg, 'break-glass');
  await breakGlassSignIn(bg, 'wrong-password-wrong-password');
  await bg.waitForSelector('text=Invalid credentials');
  await breakGlassSignIn(bg, breakGlassPassword);
  await bg.waitForURL(base);
  await bg.waitForSelector('h1:has-text("Dashboard")');
  console.log('break-glass sign-in');

  // A new break-glass password from the Users page ends that session and replaces the old password.
  await p.goto(base + 'users');
  await p.waitForSelector('button:has-text("New password")');
  await p.waitForTimeout(500);
  await p.click('button:has-text("New password")');
  await p.click('button:has-text("Confirm: replace the password")');
  const newPassword = (await (await p.waitForSelector('#breakglass-password')).textContent()).trim();
  expect(newPassword !== breakGlassPassword, 'new break-glass password');
  await emergency.close();
  const emergency2 = await context();
  const bg2 = await emergency2.newPage();
  await breakGlassSignIn(bg2, breakGlassPassword);
  await bg2.waitForSelector('text=Invalid credentials');
  await breakGlassSignIn(bg2, newPassword);
  await bg2.waitForURL(base);
  await emergency2.close();
  console.log('break-glass password replaced');

  await p.goto(base);
  await p.waitForSelector('.kpi');
  await p.waitForTimeout(1000);
  await p.screenshot({ path: `${shots}/dashboard.png`, fullPage: true });
  for (const path of ['certificates', 'agents', 'domains', 'ca-accounts', 'users', 'settings', 'audit', 'Account/Passkeys']) {
    await p.goto(base + path);
    await p.waitForSelector('h1');
    await p.waitForTimeout(800);
    expect(!(await p.isVisible('.alert.error')), `no error on ${path}`);
    await p.screenshot({ path: `${shots}/${path.replace('/', '-').toLowerCase()}.png`, fullPage: true });
  }

  // Servers: create an association code and show both installation tabs; expand a server's certificates.
  await p.goto(base + 'agents');
  await p.waitForSelector('h1');
  await p.click('text=+ Add a server');
  await p.click('text=Create association code');
  await p.waitForSelector('#association-code');
  expect((await p.textContent('#association-code')).startsWith('EC1.'), 'association code shown');
  await p.waitForTimeout(500);
  await p.screenshot({ path: `${shots}/agents-add-windows.png`, fullPage: true });
  await p.click('button.tab:has-text("Linux")');
  await p.waitForSelector('#linux-command');
  expect((await p.textContent('#linux-command')).includes('--pinnedpubkey'), 'one-line Linux command shown');
  await p.screenshot({ path: `${shots}/agents-add-linux.png`, fullPage: true });
  await p.click('text=Done');
  const certificatesButton = p.locator('button:has-text("Certificates")').first();
  if (await certificatesButton.count() > 0) {
    await certificatesButton.click();
    await p.waitForSelector('.subrow');
    await p.waitForTimeout(500);
    await p.screenshot({ path: `${shots}/agents-certificates.png`, fullPage: true });
  }

  // Certificate detail page, reached from the list. The list is filled after the first render.
  await p.goto(base + 'certificates');
  await p.waitForSelector('h1');
  const links = p.locator('table a[href^="certificates/"]');
  const wanted = process.env.EXPECT_CERTIFICATE === '1';
  await links.first().waitFor({ timeout: wanted ? 15000 : 3000 }).catch(() => {});
  expect(!wanted || await links.count() > 0, 'certificate listed');
  if (await links.count() > 0) {
    await p.goto(base + await links.first().getAttribute('href'));
    await p.waitForSelector('text=Installed on');
    await p.waitForTimeout(800);
    expect(await p.isVisible('text=Up to date'), 'deployment shown as up to date');
    await p.screenshot({ path: `${shots}/certificate-detail.png`, fullPage: true });
  }

  // A certificate uploaded through the portal (CRT + KEY + chain), then its replace and export panels.
  if (process.env.UPLOAD_CERT) {
    await p.goto(base + 'certificates');
    await p.waitForSelector('h1');
    await p.click('button:has-text("Upload a certificate")');
    await p.click('button.tab:has-text("Certificate + key")');
    // The form is re-rendered by the server: wait for the certificate + key fields.
    await p.waitForSelector('label:has-text("Private key")');
    const inputs = p.locator('input[type=file]');
    expect(await inputs.count() === 3, 'certificate, key and chain fields');
    await inputs.nth(0).setInputFiles(process.env.UPLOAD_CERT);
    await inputs.nth(1).setInputFiles(process.env.UPLOAD_KEY);
    await inputs.nth(2).setInputFiles(process.env.UPLOAD_CHAIN);
    await p.fill('input[placeholder="the first DNS name"]', 'portal-upload');
    await p.click('button:has-text("Check files")');
    await p.waitForSelector('.preview');
    expect(await p.isVisible('text=1 intermediate certificate(s)'), 'chain recognised');
    await p.screenshot({ path: `${shots}/certificate-upload.png`, fullPage: true });
    await p.click('button:has-text("Add certificate")');
    await p.waitForURL(/certificates\/[0-9a-f-]{36}$/);
    await p.waitForSelector('text=by upload');
    await p.click('button:has-text("Export")');
    await p.waitForSelector('text=PFX (with key)');
    await p.screenshot({ path: `${shots}/certificate-uploaded-export.png`, fullPage: true });
    await p.click('button:has-text("Replace")');
    await p.waitForSelector('text=Replace with a new certificate');
    await p.screenshot({ path: `${shots}/certificate-uploaded-replace.png`, fullPage: true });

    await p.goto(base + 'certificates');
    await p.waitForSelector('text=portal-upload');
    await p.waitForTimeout(500);
    expect(await p.locator('.chip.upload').count() >= 2, 'uploaded certificates marked as such');
    await p.screenshot({ path: `${shots}/certificates-with-uploads.png`, fullPage: true });
  }

  // "Use for this portal": a certificate for another name is refused and the portal keeps its certificate;
  // one for its name is served at once; going back restores the self-signed certificate.
  if (process.env.PORTAL_CERT_ID) {
    const selfSigned = await servedThumbprint(base);
    await p.goto(base + 'certificates/' + process.env.OTHER_ID);
    await clickUntil(p, 'button:has-text("Use for this portal")', 'text=does not cover');
    expect(await p.isVisible('text=keeps its current certificate'), 'refusal explained');
    expect(await servedThumbprint(base) === selfSigned, 'portal still on its certificate after a refusal');

    await p.goto(base + 'certificates/' + process.env.PORTAL_CERT_ID);
    await clickUntil(p, 'button:has-text("Use for this portal")', 'text=This certificate secures this portal');
    expect(await servedThumbprint(base) === process.env.PORTAL_THUMB, 'portal serves the chosen certificate');
    await p.screenshot({ path: `${shots}/certificate-portal.png`, fullPage: true });

    await clickUntil(p, 'button:has-text("Back to the self-signed certificate")', 'text=self-signed certificate again');
    expect(await servedThumbprint(base) === selfSigned, 'portal back on its self-signed certificate');
  }

  await browser.close();
  // The antiforgery failures of a page closed mid-request are not errors of the portal.
  const real = failures.filter(f => !/ERR_ABORTED|net::ERR_/.test(f));
  if (real.length) {
    throw new Error('Browser errors:\n' + real.join('\n'));
  }
  console.log('Portal UI OK');
})().catch(e => { console.error(e); process.exit(1); });
