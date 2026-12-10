// Portal UI test with Playwright and a virtual WebAuthn authenticator:
// break-glass sign-in -> invite an administrator -> create a passkey from the invitation ->
// sign out -> sign in with the passkey -> the invitation cannot be reused -> visit every page.
// Usage: node portal-ui.cjs <portal-url> <break-glass-password-file> <screenshot-dir>
// With EXPECT_CERTIFICATE=1 the certificate detail page must be reachable from the list.
const { chromium } = require('playwright');
const fs = require('fs');

const [base, passwordFile, shots] = process.argv.slice(2);
const expect = (cond, what) => { if (!cond) { throw new Error(`Expectation failed: ${what}`); } };

(async () => {
  fs.mkdirSync(shots, { recursive: true });
  const browser = await chromium.launch();
  const failures = [];
  const watch = (page, label) => {
    page.on('pageerror', e => failures.push(`${label}: ${e.message}`));
    page.on('console', m => { if (m.type() === 'error') { failures.push(`${label} console: ${m.text()}`); } });
  };

  // Break-glass administrator.
  const admin = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 900 } });
  const page = await admin.newPage();
  watch(page, 'break-glass');
  await page.goto(base);
  await page.waitForURL(/Account\/Login/);
  await page.screenshot({ path: `${shots}/login.png` });
  await page.goto(base + 'Account/BreakGlass');
  await page.fill('#bg-user', 'breakglass');
  await page.fill('#bg-pass', 'wrong-password-wrong-password');
  await page.click('button[type=submit]');
  await page.waitForSelector('text=Invalid credentials');
  await page.fill('#bg-user', 'breakglass');
  await page.fill('#bg-pass', fs.readFileSync(passwordFile, 'utf8').trim());
  await page.click('button[type=submit]');
  await page.waitForURL(base);
  await page.waitForSelector('h1:has-text("Dashboard")');

  await page.goto(base + 'users');
  await page.waitForSelector('text=Invite a user');
  await page.waitForTimeout(500);
  await page.fill('input[autocomplete=off]', 'alice');
  await page.click('button:has-text("Create invitation")');
  const link = (await (await page.waitForSelector('.alert.warn code')).textContent()).trim();
  expect(link.includes('/Account/Invite?token='), 'invitation link');

  // The invited user, with a platform authenticator.
  const user = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1400, height: 900 } });
  const p = await user.newPage();
  watch(p, 'alice');
  const cdp = await user.newCDPSession(p);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  await p.goto(link);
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

  const reuse = await user.newPage();
  await reuse.goto(link);
  expect((await reuse.textContent('h1')).includes('not valid'), 'invitation is single use');
  await reuse.close();

  await p.goto(base);
  await p.waitForSelector('.kpi');
  await p.waitForTimeout(1000);
  await p.screenshot({ path: `${shots}/dashboard.png`, fullPage: true });
  for (const path of ['certificates', 'agents', 'domains', 'ca-accounts', 'users', 'audit', 'Account/Passkeys']) {
    await p.goto(base + path);
    await p.waitForSelector('h1');
    await p.waitForTimeout(800);
    expect(!(await p.isVisible('.alert.error')), `no error on ${path}`);
    await p.screenshot({ path: `${shots}/${path.replace('/', '-').toLowerCase()}.png`, fullPage: true });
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

  await browser.close();
  // The antiforgery failures of a page closed mid-request are not errors of the portal.
  const real = failures.filter(f => !/ERR_ABORTED|net::ERR_/.test(f));
  if (real.length) {
    throw new Error('Browser errors:\n' + real.join('\n'));
  }
  console.log('Portal UI OK');
})().catch(e => { console.error(e); process.exit(1); });
