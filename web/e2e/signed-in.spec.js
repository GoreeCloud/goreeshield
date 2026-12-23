import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {fileURLToPath} from 'node:url';
import AxeBuilder from '@axe-core/playwright';
import {expect, test as base} from '@playwright/test';

const binary = process.env.GOREESHIELD_DEMO ?? fileURLToPath(new URL('../../goreeshield-demo', import.meta.url));
const assets = fileURLToPath(new URL('../dist', import.meta.url));
const METRICS = 'Demonstration local metrics';

// The demo makes its own certificate for each run, so only these tests accept
// an unknown certificate. The service itself always verifies Identity's.
const test = base.extend({
  ignoreHTTPSErrors: true,
  site: async ({}, use) => {
    const child = spawn(binary, [assets], {stdio: ['ignore', 'pipe', 'ignore'], env: {}});
    const [line] = await once(child.stdout, 'data');
    const url = String(line).trim();
    expect(url).toMatch(/^https:\/\/127\.0\.0\.1:\d+$/);
    const stop = async () => {
      if (child.exitCode !== null) return;
      const exited = once(child, 'exit');
      child.kill('SIGTERM');
      await exited;
    };
    await use({url, stop});
    await stop();
  },
});

const purpose = (page, name) => page.getByRole('list', {name: 'Optional purposes'}).getByRole('listitem').filter({has: page.getByRole('heading', {name})});

async function signIn(page, person, button = 'Sign in with Identity') {
  await page.getByRole('button', {name: button}).click();
  await page.getByRole('link', {name: `Continue as ${person}`}).click();
  await expect(page.getByRole('button', {name: 'Sign out'})).toBeVisible();
  await expect(page.getByText(`Signed in as ${person}`)).toBeVisible();
}

async function allow(page, name) {
  await purpose(page, name).getByRole('button', {name: 'Review and allow'}).click();
  const dialog = page.getByRole('dialog', {name: 'What would change'});
  await dialog.getByRole('checkbox').check();
  await dialog.getByRole('button', {name: 'Allow'}).click();
  await expect(dialog).toBeHidden();
}

test('each person signs in to their own choices', async ({page, site}) => {
  await page.goto(site.url);
  await expect(page.getByRole('heading', {name: 'You decide what others see'})).toBeVisible();
  await expect(page.getByText('Optional purposes')).toHaveCount(0);
  await signIn(page, 'alex');
  await expect(page.getByText('Everything optional is off')).toBeVisible();
  await allow(page, METRICS);
  await page.reload();
  await expect(page.getByText('1 of 2 allowed')).toBeVisible();

  await page.getByRole('button', {name: 'Sign out'}).click();
  await expect(page.getByText('You are signed out of GoreeShield.')).toBeVisible();
  await expect(page.getByText(METRICS)).toHaveCount(0);

  await signIn(page, 'blair', 'Use another account');
  await expect(page.getByText('Everything optional is off')).toBeVisible();
  await page.getByRole('link', {name: 'Activity'}).click();
  await expect(page.getByText('No choices recorded yet.')).toBeVisible();

  await page.getByRole('button', {name: 'Sign out'}).click();
  await signIn(page, 'alex', 'Use another account');
  await page.getByRole('link', {name: 'Activity'}).click();
  await expect(page.getByRole('list', {name: 'Recorded choices'}).getByRole('listitem')).toHaveCount(1);
});

test('the page never holds a token and its scripts cannot read the cookie', async ({page, context, site}) => {
  const bodies = [];
  page.on('response', async response => {if (response.url().includes('/api/')) bodies.push(await response.text().catch(() => ''));});
  await page.goto(site.url);
  await signIn(page, 'alex');
  await allow(page, METRICS);
  expect(await page.evaluate(() => [document.cookie, localStorage.length, sessionStorage.length])).toEqual(['', 0, 0]);
  expect(bodies.length).toBeGreaterThan(3);
  // A signed token starts a value with eyJ or has dots. A random page token can hold those letters by chance.
  expect(bodies.join('')).not.toMatch(/"eyJ|eyJ[\w-]*\.[\w-]+|refresh/);
  const cookies = (await context.cookies()).filter(c => c.name.startsWith('__Host-'));
  expect(cookies).toHaveLength(1);
  expect(cookies[0]).toMatchObject({httpOnly: true, secure: true, sameSite: 'Lax', path: '/'});
});

test('an open page cannot act for the next person', async ({page, context, site}) => {
  await page.goto(site.url);
  await signIn(page, 'alex');
  await purpose(page, METRICS).getByRole('button', {name: 'Review and allow'}).click();
  const dialog = page.getByRole('dialog', {name: 'What would change'});
  await dialog.getByRole('checkbox').check();

  const other = await context.newPage();
  await other.goto(site.url);
  await other.getByRole('button', {name: 'Sign out'}).click();
  await signIn(other, 'blair', 'Use another account');

  await dialog.getByRole('button', {name: 'Allow'}).click();
  await expect(page.getByRole('alert')).toContainText('nothing was changed');
  await expect(page.getByText('Everything optional is off')).toBeVisible();
  await other.reload();
  await expect(other.getByText('Everything optional is off')).toBeVisible();
});

test('a long account name stays on one line beside Sign out', async ({page, site}) => {
  await page.route('**/api/v1/session', async route => {
    const response = await route.fetch();
    const body = await response.json();
    if (body.account) body.account = 'a.very.long.account.name.'.repeat(8);
    await route.fulfill({response, json: body});
  });
  await page.goto(site.url);
  await page.getByRole('button', {name: 'Sign in with Identity'}).click();
  await page.getByRole('link', {name: 'Continue as alex'}).click();
  const check = async () => {
    const button = await page.getByRole('button', {name: 'Sign out'}).boundingBox();
    const brand = await page.getByText('GoreeShield', {exact: true}).first().boundingBox();
    expect(Math.abs(button.y + button.height / 2 - brand.y - brand.height / 2)).toBeLessThan(12);
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
  };
  await check();
  // Phones use different fonts, so the row must hold with wide letters too.
  for (const font of ['', '* { font-family: monospace !important; }']) {
    if (font) await page.evaluate(css => {
      const sheet = new CSSStyleSheet();
      sheet.replaceSync(css);
      document.adoptedStyleSheets = [sheet];
    }, font);
    for (const width of [412, 360, 320]) {
      await page.setViewportSize({width, height: 740});
      await check();
    }
  }
});

test('the sign-in page works in every state and size', async ({page, site}) => {
  const outside = [];
  page.on('request', request => {if (!request.url().startsWith(site.url)) outside.push(request.url());});
  const button = page.getByRole('button', {name: 'Sign in with Identity'});
  const fits = async () => {
    const box = await button.boundingBox();
    const {scroll, width} = await page.evaluate(() => ({scroll: document.documentElement.scrollWidth, width: document.documentElement.clientWidth}));
    expect(scroll).toBeLessThanOrEqual(width);
    expect(box.x).toBeGreaterThanOrEqual(0);
    expect(box.x + box.width).toBeLessThanOrEqual(width);
    // Nothing, the artwork included, lies over the button or the words.
    expect(await page.evaluate(() => [...document.querySelectorAll('.welcome__text > *, .welcome__more > *')].filter(node => {
      node.scrollIntoView({block: 'center'});
      const {left, top, height} = node.getBoundingClientRect();
      const hit = document.elementFromPoint(left + 2, top + height / 2);
      return !(node.contains(hit) || hit?.contains(node)) || hit.closest('svg');
    }).map(node => node.className))).toEqual([]);
  };
  await page.goto(site.url);
  for (const [width, height] of [[1920, 1080], [1280, 800], [1000, 640], [844, 390], [820, 1180], [412, 840], [320, 568]]) {
    await page.setViewportSize({width, height});
    await expect(button).toBeEnabled();
    await fits();
    await expect(page.locator('.scene:visible')).toHaveCount(1);
  }
  await page.goto(site.url + '/callback?state=x&code=y');
  await expect(page.getByRole('alert')).toContainText('Sign-in did not finish');
  await fits();

  // The keyboard reaches the main button first.
  await page.getByRole('heading', {level: 1}).focus();
  await page.keyboard.press('Tab');
  await expect(button).toBeFocused();
  expect(outside).toEqual([]);
});

test('says when the service does not answer and lets the person try again', async ({page, site}) => {
  let down = true;
  await page.route('**/api/v1/session', route => down ? route.abort() : route.continue());
  await page.goto(site.url);
  await expect(page.getByRole('alert')).toContainText('not responding');
  await expect(page.getByRole('button', {name: 'Sign in with Identity'})).toHaveCount(0);
  const {violations} = await new AxeBuilder({page}).analyze();
  expect(violations.map(v => v.id)).toEqual([]);
  down = false;
  await page.getByRole('button', {name: 'Try again'}).click();
  await expect(page.getByRole('button', {name: 'Sign in with Identity'})).toBeEnabled();
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('says when sign-in did not finish or the service stopped', async ({page, site}) => {
  await page.goto(site.url + '/callback?state=x&code=y');
  await expect(page.getByRole('alert')).toContainText('Sign-in did not finish');
  expect(new URL(page.url()).hash).toBe('');
  await signIn(page, 'alex');
  await allow(page, METRICS);
  await site.stop();
  await page.getByRole('button', {name: 'Refresh'}).click();
  await expect(page.getByRole('alert')).toContainText('not responding');
  await expect(page.getByText('Allowed', {exact: true})).toHaveCount(0);
});

for (const colorScheme of ['light', 'dark']) {
  test(`signed-in pages have no detected accessibility or overflow problems in ${colorScheme}`, async ({page, site}, info) => {
    await page.emulateMedia({colorScheme, reducedMotion: 'reduce'});
    const check = async name => {
      if (process.env.SCREENSHOTS) await page.screenshot({path: `${process.env.SCREENSHOTS}/${info.project.name}-${colorScheme}-${name}.png`});
      const {violations} = await new AxeBuilder({page}).analyze();
      expect(violations.map(v => `${v.id}: ${v.nodes.map(n => n.target).join(', ')}`)).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    };
    await page.goto(site.url);
    await expect(page.getByRole('button', {name: 'Sign in with Identity'})).toBeEnabled();
    await check('signed-out');
    await page.getByRole('link', {name: 'About'}).click();
    await expect(page.getByRole('link', {name: 'Choices'})).toHaveCount(0);
    await check('signed-out-about');
    await page.getByRole('link', {name: 'Sign in'}).click();
    await signIn(page, 'alex');
    await allow(page, METRICS);
    await check('signed-in');
    await page.getByRole('link', {name: 'Activity'}).click();
    await expect(page.getByRole('list', {name: 'Recorded choices'})).toBeVisible();
    await check('signed-in-activity');
  });
}
