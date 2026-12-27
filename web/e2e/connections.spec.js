import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {fileURLToPath} from 'node:url';
import AxeBuilder from '@axe-core/playwright';
import {expect, test as base} from '@playwright/test';

const binary = process.env.GOREESHIELD_DEMO ?? fileURLToPath(new URL('../../goreeshield-demo', import.meta.url));
const assets = fileURLToPath(new URL('../dist', import.meta.url));

// As in signed-in.spec.js, with a made-up Relay: four connections for alex, none for blair.
const test = base.extend({
  ignoreHTTPSErrors: true,
  mode: ['relay', {option: true}],
  site: async ({mode}, use) => {
    const child = spawn(binary, [assets, ...(mode ? [mode] : [])], {stdio: ['ignore', 'pipe', 'ignore'], env: {}});
    const [line] = await once(child.stdout, 'data');
    await use(String(line).trim());
    const exited = once(child, 'exit');
    child.kill('SIGTERM');
    await exited;
  },
});

async function signIn(page, site, person = 'alex', view = 'Connections') {
  await page.goto(site);
  await page.getByRole('button', {name: 'Sign in with Identity'}).click();
  await page.getByRole('link', {name: `Continue as ${person}`}).click();
  await expect(page.getByRole('button', {name: 'Sign out'})).toBeVisible();
  if (view) await page.getByRole('link', {name: view, exact: true}).click();
}
const connection = (page, app) => page.getByRole('list', {name: 'Connections'}).getByRole('listitem').filter({has: page.getByRole('heading', {name: new RegExp('^' + app)})});
const reached = item => item.locator('.line__out > span').evaluate(node => node.getBoundingClientRect().width / node.parentElement.getBoundingClientRect().width);

test('a person reads, allows and withdraws one connection', async ({page, site}) => {
  await signIn(page, site);
  await expect(page.getByText('2 of 4 allowed')).toBeVisible();
  const photos = connection(page, 'Photos');
  await expect(photos).toContainText('Living room frame');
  await expect(photos).toContainText('Off until you decide');
  expect(await reached(photos)).toBe(0);
  await expect(connection(page, 'Memos')).toContainText('Nothing is sent');
  expect(await reached(connection(page, 'Memos'))).toBe(0);
  await expect(connection(page, 'Contacts')).toContainText('You withdrew this on');

  await photos.getByRole('button', {name: 'Review'}).click();
  const ask = page.getByRole('dialog', {name: 'Let Photos send to Living room frame?'});
  for (const text of ['New photos in the Family album, with their date', 'frame.home.example', 'Each time a photo is added', 'Relay deletes its copy within two days. The frame decides'])
    await expect(ask).toContainText(text);
  await expect(ask.getByRole('button', {name: 'Allow'})).toBeDisabled();
  await ask.getByRole('button', {name: 'Not now'}).click();
  await expect(photos.getByRole('heading')).toBeFocused();

  await photos.getByRole('button', {name: 'Review'}).click();
  await ask.getByRole('checkbox').check();
  await ask.getByRole('button', {name: 'Allow'}).click();
  await expect(ask).toBeHidden();
  await expect(page.getByText('3 of 4 allowed')).toBeVisible();
  await expect(page.getByText('Photos may send to Living room frame.')).toBeVisible();
  await expect(photos.getByRole('heading')).toBeFocused();
  await expect.poll(() => reached(photos)).toBe(1);
  await page.reload();
  await expect(page.getByText('3 of 4 allowed')).toBeVisible();

  await photos.getByRole('button', {name: 'Withdraw'}).click();
  await expect(photos).toContainText('You withdrew this today');
  await expect.poll(() => reached(photos)).toBe(0);
  await page.getByRole('button', {name: 'Withdraw all'}).click();
  await expect(page.getByText('Nothing is sent', {exact: true})).toBeVisible();
  await expect(page.getByRole('button', {name: 'Withdraw all'})).toHaveCount(0);
});

test('a connection that changed is not allowed', async ({page, site}) => {
  await signIn(page, site);
  await page.route('**/api/v1/connections', (route, request) => (request.method() === 'POST' ? route.fulfill({status: 409, body: 'changed'}) : route.fallback()));
  await connection(page, 'Photos').getByRole('button', {name: 'Review'}).click();
  await page.getByRole('dialog').getByRole('checkbox').check();
  await page.getByRole('dialog').getByRole('button', {name: 'Allow'}).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByRole('alert')).toContainText('Photos to Living room frame changed while you looked. Nothing was allowed.');
  await expect(page.getByText('2 of 4 allowed')).toBeVisible();
});

test('without Relay nothing is assumed and choices still work', async ({page, site}) => {
  let away = true;
  await page.route('**/api/v1/connections', route => (away ? route.fulfill({status: 503, body: 'x'}) : route.fallback()));
  await signIn(page, site);
  await expect(page.getByRole('heading', {name: 'Your connections cannot be shown'})).toBeVisible();
  await expect(page.getByText('What you allowed earlier may still be sent.')).toBeVisible();
  await expect(page.getByText('allowed', {exact: true})).toHaveCount(0);
  await page.getByRole('link', {name: 'Activity'}).click();
  await expect(page.getByRole('alert')).toContainText('cannot be shown right now');
  await page.getByRole('link', {name: 'Choices'}).click();
  await expect(page.getByText('Everything optional is off')).toBeVisible();
  await page.getByRole('link', {name: 'Connections'}).click();
  await expect(page.getByRole('button', {name: 'Try again'})).toBeEnabled();
  away = false;
  await page.getByRole('button', {name: 'Try again'}).click();
  await expect(page.getByText('2 of 4 allowed')).toBeVisible();
});

test('each person sees only their own', async ({page, site}) => {
  await signIn(page, site);
  await expect(page.getByText('2 of 4 allowed')).toBeVisible();
  await page.getByRole('button', {name: 'Sign out'}).click();
  await page.getByRole('button', {name: 'Use another account'}).click();
  await page.getByRole('link', {name: 'Continue as blair'}).click();
  await page.getByRole('link', {name: 'Connections'}).click();
  await expect(page.getByRole('heading', {name: 'Nothing to decide'})).toBeVisible();
  await expect(page.getByText('Photos')).toHaveCount(0);
  await page.getByRole('link', {name: 'Activity'}).click();
  await expect(page.getByText('Nothing recorded yet.')).toBeVisible();
});

test('a session that ended returns to the sign-in page', async ({page, site}) => {
  await signIn(page, site);
  await expect(page.getByText('2 of 4 allowed')).toBeVisible();
  await page.context().clearCookies({name: '__Host-goreeshield-session'});
  await connection(page, 'Clock').getByRole('button', {name: 'Withdraw'}).click();
  await expect(page.getByRole('button', {name: 'Sign in with Identity'})).toBeVisible();
  await expect(page.getByRole('alert')).toContainText('You were signed out');
  await expect(page.getByText('Bedroom light')).toHaveCount(0);
});

test('activity shows choices and connections together', async ({page, site}) => {
  await signIn(page, site, 'alex', 'Choices');
  await page.getByRole('button', {name: 'Review and allow'}).first().click();
  await page.getByRole('dialog').getByRole('checkbox').check();
  await page.getByRole('dialog').getByRole('button', {name: 'Allow'}).click();
  await page.getByRole('link', {name: 'Activity'}).click();
  const entries = page.getByRole('list', {name: 'Recorded activity'}).getByRole('listitem');
  await expect(entries).toHaveCount(10);
  await expect(entries.nth(0)).toContainText('You allowed a purpose');
  await expect(entries.nth(1)).toContainText('New request, switched off');
  await expect(entries.nth(1)).toContainText('Photos to Living room frame');
  await expect(entries.nth(1)).toContainText('Today');
  await expect(entries.nth(3)).toContainText('New request');
  await expect(entries.nth(4)).toContainText('Paused on the server');
});

for (const colorScheme of ['light', 'dark']) {
  test(`it is readable and fits in ${colorScheme}`, async ({page, site}) => {
    await page.emulateMedia({colorScheme});
    await signIn(page, site);
    await expect(page.getByText('2 of 4 allowed')).toBeVisible();
    const clean = async () => expect((await new AxeBuilder({page}).analyze()).violations).toEqual([]);
    const fits = async () => expect(await page.evaluate(() => {
      const root = document.documentElement;
      const links = [...document.querySelectorAll('nav a')].map(a => a.getBoundingClientRect());
      return {over: root.scrollWidth - root.clientWidth, rows: new Set(links.map(l => Math.round(l.top))).size, low: links.filter(l => l.height < 44).length};
    })).toEqual({over: 0, rows: 1, low: 0});
    await clean();
    for (const width of [320, 360, 412, 700, 1280]) {
      await page.setViewportSize({width, height: 800});
      await fits();
    }
    await page.setViewportSize({width: 390, height: 700});
    await connection(page, 'Photos').getByRole('button', {name: 'Review'}).click();
    await expect(page.getByRole('dialog').getByRole('button', {name: 'Allow'})).toBeInViewport({ratio: 1});
    await expect(page.getByRole('dialog').getByRole('checkbox')).toBeInViewport({ratio: 1});
    await page.waitForTimeout(400);
    await clean();
    await page.getByRole('button', {name: 'Not now'}).click();
    await page.getByRole('link', {name: 'Activity'}).click();
    await expect(page.getByRole('list', {name: 'Recorded activity'})).toBeVisible();
    await clean();
    await fits();
  });
}

test('the line does not move when a person asks for less movement', async ({page, site}) => {
  await page.emulateMedia({reducedMotion: 'reduce'});
  await signIn(page, site);
  // GoreeCloud UI leaves a hundredth of a millisecond, which nobody sees.
  const longest = await connection(page, 'Clock').locator('.line, .line *').evaluateAll(nodes => Math.max(...nodes.flatMap(n => {
    const style = getComputedStyle(n);
    return [...style.transitionDuration.split(', '), ...style.transitionDelay.split(', ')].map(parseFloat);
  })));
  expect(longest).toBeLessThan(0.001);
});

test.describe('when Relay is not configured', () => {
  test.use({mode: ''});
  test('the page does not offer connections', async ({page, site}) => {
    await signIn(page, site, 'alex', '');
    await expect(page.getByRole('link', {name: 'Activity'})).toBeVisible();
    await expect(page.getByRole('link', {name: 'Connections'})).toHaveCount(0);
    await page.goto(site + '/#connections');
    await page.reload();
    await expect(page.getByRole('heading', {name: 'Choices', level: 1})).toBeVisible();
  });
});
