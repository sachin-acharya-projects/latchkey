// End-to-end test in a real Chrome against deploy/test-stack:
// owner sign-in with forced MFA enrollment, console flows, passkeys.
//   LATCH_TEST_MASTER_KEY=... docker compose -f ../deploy/test-stack/compose.yml up -d && pnpm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import puppeteer from 'puppeteer-core';

const BASE = process.env.LATCH_E2E_URL ?? 'http://localhost:58083';
const SHOTS = process.env.LATCH_E2E_SHOTS ?? 'screenshots';
mkdirSync(SHOTS, { recursive: true });

function totp(secret, t = Date.now()) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of secret) bits += alphabet.indexOf(ch).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const h = createHmac('sha1', key).update(msg).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, '0');
}

const shot = (page, name) => page.screenshot({ path: `${SHOTS}/${name}.png`, fullPage: true });
async function clickText(page, selector, text) {
  const el = await page.waitForSelector(`::-p-xpath(//${selector}[normalize-space()="${text}" or .//text()[normalize-space()="${text}"]])`, { visible: true });
  await el.click();
}

test('console end to end', { timeout: 180_000 }, async () => {
  let page;
  // Bootstrap the owner the way an admin would on the server.
  execFileSync('docker', ['exec', '-i', 'latchkey-test', '/latch', 'admin', 'create-owner', '-username', 'sachin'],
    { input: 'owner passphrase here\n' });

  const browser = await puppeteer.launch({ executablePath: '/usr/bin/google-chrome', headless: true, args: ['--no-sandbox'] });
  try {
    page = await browser.newPage();
    await page.setViewport({ width: 1280, height: 860 });
    const errors = [];
    page.on('pageerror', (e) => errors.push(e.message));
    // Script errors fail the test; failed HTTP requests are listed so each
    // one is a known, intended response.
    page.on('console', (m) => m.type() === 'error' && !m.text().startsWith('Failed to load resource') && errors.push(m.text()));
    const failed = [];
    page.on('response', (r) => r.status() >= 400 && failed.push(`${r.status()} ${new URL(r.url()).pathname}`));

    // 1. Owner signs in; admins must set up two-step verification first.
    await page.goto(`${BASE}/console/`);
    await page.waitForSelector('input[name=username]');
    assert.match(page.url(), /\/login\?rd=/);
    await page.type('input[name=username]', 'sachin');
    await page.type('input[name=password]', 'owner passphrase here');
    await Promise.all([page.waitForNavigation(), page.click('button[type=submit]')]);
    if (!/\/login\/enroll/.test(page.url())) console.log('PAGE:', await page.$eval('main', (e) => e.innerText));
    assert.match(page.url(), /\/login\/enroll/, 'admin without MFA is sent to enrollment');
    await shot(page, '01-enroll');
    const secret = await page.$eval('code', (e) => e.textContent.trim());
    await page.type('input[name=code]', totp(secret));
    await Promise.all([page.waitForNavigation(), page.click('button[type=submit]')]);
    assert.equal((await page.$$('.codes span')).length, 10, 'recovery codes shown');
    await Promise.all([page.waitForNavigation(), clickText(page, 'a', 'I saved them')]);

    // 2. Console home.
    await page.waitForSelector('h1');
    assert.match(await page.$eval('h1', (e) => e.textContent), /Good to see you, sachin/);
    await shot(page, '02-home');

    // 3. Add a person.
    await clickText(page, 'a', 'People');
    await clickText(page, 'button', 'Add person');
    await page.type('#fn', 'Alice');
    await page.type('#ln', 'Doe');
    assert.equal(await page.$eval('#un', (e) => e.value), 'alice', 'username suggested from the first name');
    await page.type('#em', 'alice@example.com');
    await page.type('#pw', 'correct horse battery');
    await shot(page, '03-add-person');
    await clickText(page, 'button', 'Add');
    await page.waitForSelector('.item .title ::-p-text(Alice Doe)');
    await page.waitForSelector('dialog[open]', { hidden: true });
    await shot(page, '04-people');

    // Validation errors show next to the field.
    await clickText(page, 'button', 'Add person');
    await page.type('#fn', 'Other');
    await page.$eval('#un', (e) => { e.value = ''; e.dispatchEvent(new Event('input', { bubbles: true })); });
    await page.type('#un', 'ALICE');
    await clickText(page, 'button', 'Add');
    await page.waitForSelector('dialog[open] .error');
    assert.match(await page.$eval('dialog[open] .error', (e) => e.textContent), /taken/);
    await page.keyboard.press('Escape');
    await page.waitForSelector('dialog[open]', { hidden: true });

    // Profile photo: upload from the person's sheet.
    await clickText(page, 'span', 'Alice Doe');
    const file = await page.waitForSelector('dialog[open] input[type=file]');
    await file.uploadFile(new URL('./fixtures/photo.png', import.meta.url).pathname);
    await page.waitForSelector('dialog[open] img.avatar');
    await page.waitForSelector('dialog[open] ::-p-text(Photo updated.)');
    await shot(page, '04b-person');
    await page.keyboard.press('Escape');
    await page.waitForSelector('dialog[open]', { hidden: true });
    await page.waitForSelector('.item img.avatar');

    // 4. A group with alice in it.
    await clickText(page, 'a', 'Groups');
    await clickText(page, 'button', 'New group');
    await page.type('#gn', 'Family');
    await clickText(page, 'button', 'Create');
    await page.waitForSelector('dialog[open]', { hidden: true });
    await clickText(page, 'span', 'Family');
    await page.waitForSelector('select');
    const opt = await page.$eval('dialog[open] select', (s) => [...s.options].find((o) => o.text.includes('alice')).value);
    await page.select('dialog[open] select', opt);
    await clickText(page, 'button', 'Add');
    await page.waitForSelector('dialog[open] .sub ::-p-text(@alice)');
    await shot(page, '05-group');
    await page.keyboard.press('Escape');
    await page.waitForSelector('dialog[open]', { hidden: true });

    // 5. A service; its sign-in setup opens right after.
    await clickText(page, 'a', 'Services');
    await clickText(page, 'button', 'Add service');
    await page.type('#an', 'Jellyfin');
    await page.type('#ah', 'jellyfin.example.com');
    await page.type('#ac', 'Media');
    await clickText(page, 'button', 'Add');
    await page.waitForSelector('::-p-text(caddy.import: latchkey-auth)');
    await page.type('#ru', 'https://jellyfin.example.com/sso/OID/redirect/latchkey');
    await clickText(page, 'button', 'Set up single sign-on');
    await page.waitForSelector('.copy.secret code');
    await shot(page, '06-app-signin');
    await page.keyboard.press('Escape');
    await page.waitForSelector('dialog[open]', { hidden: true });

    // 6. Give Family access with a live preview.
    await clickText(page, 'a', 'Access');
    await page.waitForSelector('table.matrix');
    await page.hover('table.matrix tbody tr');
    await page.click('table.matrix tbody tr button.add');
    await page.waitForSelector('::-p-text(person gains access)');
    assert.match(await page.$eval('.preview', (e) => e.textContent), /1 person gains access/);
    await shot(page, '07-grant-preview');
    await clickText(page, 'button', 'Give access');
    await page.waitForSelector('button.chip');
    await shot(page, '08-matrix');

    // 7. Explain.
    await clickText(page, 'button', 'Why…?');
    const alice = await page.$eval('#exu', (s) => [...s.options].find((o) => o.text.includes('@alice')).value);
    await page.select('#exu', alice);
    await page.select('#exa', 'jellyfin');
    await page.waitForSelector('pre.explain');
    assert.match(await page.$eval('pre.explain', (e) => e.textContent), /ALLOWED/);
    await shot(page, '09-explain');
    await page.keyboard.press('Escape');
    await page.waitForSelector('dialog[open]', { hidden: true });

    // 8. Passkey with Chrome's virtual authenticator, then sign in with it.
    const cdp = await page.createCDPSession();
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal',
      hasResidentKey: true, hasUserVerification: true, isUserVerified: true } });
    await page.goto(`${BASE}/account/passkeys`);
    await page.type('#pk-label', 'Laptop');
    await Promise.all([page.waitForNavigation(), page.click('button[data-passkey=register]')]);
    await page.waitForSelector('::-p-text(Laptop)');
    await shot(page, '10-passkeys');
    await page.goto(`${BASE}/account`);
    await Promise.all([page.waitForNavigation(), clickText(page, 'button', 'Sign out')]);
    await page.goto(`${BASE}/console/`);
    await page.waitForSelector('button[data-passkey=signin]:not([hidden])');
    await shot(page, '11-login');
    await Promise.all([page.waitForNavigation(), page.click('button[data-passkey=signin]')]);
    await page.waitForSelector('h1');
    assert.match(await page.$eval('.me', (e) => e.textContent), /Passkey/);

    // 9. Phone-sized screen.
    await page.setViewport({ width: 390, height: 800 });
    await new Promise((r) => setTimeout(r, 300)); // the sidebar animates out of view after the resize
    await page.waitForSelector('button.menu', { visible: true });
    await shot(page, '12a-mobile');
    const overflow = await page.evaluate(() => {
      const w = document.documentElement.clientWidth;
      return [...document.querySelectorAll('main *')].filter((e) => e.getBoundingClientRect().right > w + 1)
        .slice(0, 5).map((e) => `${e.tagName}.${[...e.classList].join('.')} right=${Math.round(e.getBoundingClientRect().right)}`);
    });
    assert.deepEqual(overflow, [], `no sideways scrolling on phones (viewport 390px)`);
    await page.click('button.menu');
    await new Promise((r) => setTimeout(r, 400)); // let the slide-in finish
    assert.match(await page.$eval('aside', (e) => e.className), /open/, 'menu opens on phones');
    await shot(page, '12-mobile-menu');

    // Dark mode (follows the device setting).
    await page.setViewport({ width: 1280, height: 860 });
    await page.emulateMediaFeatures([{ name: 'prefers-color-scheme', value: 'dark' }]);
    await page.goto(`${BASE}/console/people`);
    await page.waitForSelector('.item .title ::-p-text(Alice Doe)');
    await shot(page, '13-dark-people');
    await clickText(page, 'span', 'Alice Doe');
    await page.waitForSelector('dialog[open] img.avatar');
    await new Promise((r) => setTimeout(r, 400)); // sheet opening animation
    await shot(page, '14-dark-person');

    assert.deepEqual(errors, [], 'no JavaScript errors in the browser');
    console.log('failed requests (all expected):', failed);
    const expected = [/^401 \/api\/v1\/me$/, /^422 \/api\/v1\/users$/, /^404 \/api\/v1\/apps\/jellyfin\/oidc$/];
    for (const f of failed) assert.ok(expected.some((re) => re.test(f)), `unexpected failed request: ${f}`);
  } catch (e) {
    if (page) await shot(page, 'FAILED').catch(() => {});
    throw e;
  } finally {
    await browser.close();
  }
});
