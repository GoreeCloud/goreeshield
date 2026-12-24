import {spawn} from 'node:child_process';
import {createHash} from 'node:crypto';
import {once} from 'node:events';
import {fileURLToPath} from 'node:url';
import AxeBuilder from '@axe-core/playwright';
import {expect, test as base} from '@playwright/test';

const binary = process.env.GOREESHIELD_PREVIEW ?? fileURLToPath(new URL('../../goreeshield-preview', import.meta.url));
const assets = fileURLToPath(new URL('../dist', import.meta.url));
const METRICS = 'Demonstration local metrics';
const REMOTE = 'Demonstration remote assistance';
// The app icon as the founder approved it, from products/goreeshield in brand-assets.
const APPROVED_ICON = '7f92dfb63765bd7e25220ba317309917ea4a9ace52c81fcaf0034e4a27f670a6';

const test = base.extend({
  server: async ({}, use) => {
    const child = spawn(binary, ['--assets', assets], {stdio: ['ignore', 'pipe', 'inherit'], env: {}});
    const [line] = await once(child.stdout, 'data');
    const url = /http:\/\/127\.0\.0\.1:\d+\//.exec(String(line))?.[0];
    expect(url, 'server address').toBeTruthy();
    const stop = async () => {
      if (child.exitCode !== null) return;
      const exited = once(child, 'exit');
      child.kill('SIGTERM');
      await exited;
    };
    await use({url, stop});
    await stop();
  },
  // Fails a test on any request that leaves the loopback origin and on any
  // console error, including a Content-Security-Policy violation.
  center: async ({page, server}, use) => {
    const outside = [];
    const problems = [];
    page.on('request', request => {if (!request.url().startsWith(server.url)) outside.push(request.url());});
    page.on('pageerror', error => problems.push(String(error)));
    page.on('console', message => {if (message.type() === 'error') problems.push(message.text());});
    await page.goto(server.url);
    await expect(page.getByText('Everything optional is off')).toBeVisible();
    await use(page);
    expect(outside).toEqual([]);
    expect(problems).toEqual([]);
  },
});

const purpose = (page, name) => page.getByRole('list', {name: 'Optional purposes'}).getByRole('listitem').filter({has: page.getByRole('heading', {name})});

async function allow(page, name) {
  await purpose(page, name).getByRole('button', {name: 'Review and allow'}).click();
  const dialog = page.getByRole('dialog', {name: 'What would change'});
  await dialog.getByRole('checkbox').check();
  await dialog.getByRole('button', {name: 'Allow'}).click();
  await expect(dialog).toBeHidden();
}

async function expectAccessible(page) {
  const {violations} = await new AxeBuilder({page}).analyze();
  expect(violations.map(v => `${v.id}: ${v.nodes.map(n => n.target).join(', ')}`)).toEqual([]);
}

test('explains a choice before recording it, then withdraws in one step', async ({center: page}) => {
  const row = purpose(page, METRICS);
  await expect(row.getByText('Off', {exact: true})).toBeVisible();
  await row.getByRole('button', {name: 'Review and allow'}).click();

  const dialog = page.getByRole('dialog', {name: 'What would change'});
  await expect(dialog.getByText(`${REMOTE} stays off.`)).toBeVisible();
  await expect(dialog.getByText('No processing starts. This is a synthetic example.')).toBeVisible();
  await expect(dialog.getByRole('button', {name: 'Allow'})).toBeDisabled();

  // Leaving the review records nothing.
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(page.getByText('Everything optional is off')).toBeVisible();

  await allow(page, METRICS);
  await expect(row.getByText('Allowed', {exact: true})).toBeVisible();
  await expect(purpose(page, REMOTE).getByText('Off', {exact: true})).toBeVisible();
  await expect(row.getByRole('heading')).toBeFocused();

  await row.getByRole('button', {name: 'Withdraw'}).click();
  await expect(page.getByText('Everything optional is off')).toBeVisible();
  await expect(row.getByRole('heading')).toBeFocused();
});

test('withdraws everything and keeps a history that restores nothing', async ({center: page}) => {
  await allow(page, METRICS);
  await allow(page, REMOTE);
  await expect(page.getByText('2 of 3 allowed')).toBeVisible();
  await page.getByRole('button', {name: 'Withdraw all'}).click();
  await expect(page.getByText('Everything optional is off')).toBeVisible();

  await page.getByRole('link', {name: 'Activity'}).click();
  await expect(page.getByRole('heading', {name: 'Activity'})).toBeVisible();
  const history = page.getByRole('list', {name: 'Recorded choices'});
  const entries = history.getByRole('listitem');
  await expect(entries).toHaveCount(4);
  await expect(entries.first()).toContainText('Withdrawn');
  await expect(entries.last()).toContainText('Allowed');
  await expect(entries.filter({hasText: 'Not confirmed by an application'})).toHaveCount(4);
  await expect(history.getByRole('button')).toHaveCount(0);
});

test('refuses a review that another tab made out of date', async ({page, context, server}) => {
  await page.goto(server.url);
  await purpose(page, METRICS).getByRole('button', {name: 'Review and allow'}).click();
  const dialog = page.getByRole('dialog', {name: 'What would change'});
  await dialog.getByRole('checkbox').check();

  const other = await context.newPage();
  await other.goto(server.url);
  await allow(other, REMOTE);

  await dialog.getByRole('button', {name: 'Allow'}).click();
  await expect(page.getByRole('alert')).toContainText('Nothing was recorded');
  await expect(page.getByText('1 of 3 allowed')).toBeVisible();
  await expect(purpose(page, METRICS).getByText('Off', {exact: true})).toBeVisible();
});

test('shows no permission once the service has stopped', async ({page, server}) => {
  await page.goto(server.url);
  await allow(page, METRICS);
  await server.stop();
  await page.getByRole('button', {name: 'Refresh'}).click();
  await expect(page.getByRole('alert')).toContainText('not responding');
  await expect(page.getByText('No permission is assumed')).toBeVisible();
  await expect(page.getByText('Allowed', {exact: true})).toHaveCount(0);
});

test('works from the keyboard', async ({center: page}) => {
  await page.keyboard.press('Tab');
  await expect(page.getByRole('link', {name: 'Skip to content'})).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('main')).toBeFocused();

  await purpose(page, METRICS).getByRole('button', {name: 'Review and allow'}).focus();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog', {name: 'What would change'});
  await dialog.getByRole('checkbox').focus();
  await page.keyboard.press('Space');
  await dialog.getByRole('button', {name: 'Allow'}).focus();
  await page.keyboard.press('Enter');
  await expect(page.getByText('1 of 3 allowed')).toBeVisible();
});

for (const colorScheme of ['light', 'dark']) {
  test(`has no detected accessibility or overflow problems in ${colorScheme}`, async ({center: page}, info) => {
    await page.emulateMedia({colorScheme, reducedMotion: 'reduce'});
    await allow(page, METRICS);
    const check = async name => {
      if (process.env.SCREENSHOTS) await page.screenshot({path: `${process.env.SCREENSHOTS}/${info.project.name}-${colorScheme}-${name}.png`, fullPage: name !== 'review'});
      await expectAccessible(page);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0);
    };
    await check('choices');
    await purpose(page, REMOTE).getByRole('button', {name: 'Review and allow'}).click();
    await expect(page.getByRole('dialog')).toBeVisible();
    await check('review');
    await page.keyboard.press('Escape');
    await page.getByRole('link', {name: 'Activity'}).click();
    await expect(page.getByRole('list', {name: 'Recorded choices'})).toBeVisible();
    await check('activity');
    await page.getByRole('link', {name: 'About'}).click();
    await check('about');
  });
}

test('the open page is easy to tell apart in high contrast', async ({center: page}) => {
  await page.emulateMedia({forcedColors: 'active'});
  for (const open of ['Choices', 'Activity', 'About']) {
    await page.getByRole('link', {name: open, exact: true}).click();
    await expect(page.getByRole('link', {name: open, exact: true})).toHaveAttribute('aria-current', 'page');
    const lines = await page.getByRole('navigation', {name: 'Privacy Center'}).getByRole('link').evaluateAll(links =>
      links.map(link => ({name: link.textContent, line: getComputedStyle(link).borderBlockEndColor})));
    const [current] = lines.filter(({name}) => name === open);
    const others = lines.filter(({name}) => name !== open);
    expect(new Set(others.map(({line}) => line)).size).toBe(1);
    expect(others[0].line).not.toBe(current.line);
    // A transparent line is drawn in high contrast, so the other tabs must match the page.
    expect(others[0].line).toBe(await page.evaluate(() => {
      const probe = document.body.appendChild(document.createElement('i'));
      probe.style.color = 'Canvas';
      const color = getComputedStyle(probe).color;
      probe.remove();
      return color;
    }));
  }
});

test('shows the approved app icon in the page and the browser tab', async ({center: page}) => {
  const shown = page.getByRole('banner').locator('img');
  await expect(shown).toHaveJSProperty('complete', true);
  expect(await shown.evaluate(image => image.naturalWidth)).toBeGreaterThan(0);
  const addresses = [await shown.evaluate(image => image.src), await page.locator('link[rel="icon"]').evaluate(link => link.href)];
  for (const address of addresses) {
    const served = await page.request.get(address);
    expect(served.headers()['content-type']).toContain('image/svg+xml');
    expect(createHash('sha256').update(await served.body()).digest('hex')).toBe(APPROVED_ICON);
  }
});
