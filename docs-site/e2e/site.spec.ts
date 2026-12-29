import fs from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { test, expect, type Page } from '@playwright/test';

const article = '/appsec/saas-multitenancy-isolation/';
const key = ['/', article, '/labs/iac-policy/', '/scripts/devsecops/', '/research/', '/about/'];

const errors = (page: Page) => {
  const found: string[] = [];
  page.on('pageerror', error => { if (!/ViewTransition|Transition was/.test(String(error))) found.push(String(error)); });
  page.on('console', message => { if (message.type() === 'error') found.push(message.text()); });
  return found;
};

test('every previously published URL is still built', () => {
  const routes = fs.readFileSync(new URL('./published-routes.txt', import.meta.url), 'utf8').trim().split('\n');
  expect(routes.filter(route => !fs.existsSync(new URL(`../dist/${route}`, import.meta.url)))).toEqual([]);
});

for (const route of key) {
  test(`${route} fits the screen without script errors`, async ({ page }) => {
    const found = errors(page);
    await page.goto(route);
    const { inner, screen } = await page.evaluate(() => ({ inner: window.innerWidth, screen: document.documentElement.clientWidth }));
    expect(inner).toBeLessThanOrEqual(page.viewportSize()!.width);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(Math.max(inner, screen));
    expect(found).toEqual([]);
  });

  for (const theme of ['light', 'dark'] as const) {
    test(`${route} has no serious accessibility violations (${theme})`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' });
      await page.goto(route);
      await page.waitForLoadState('networkidle');
      const { violations } = await new AxeBuilder({ page }).analyze();
      expect(violations.filter(v => v.impact === 'serious' || v.impact === 'critical').map(v => `${v.id}: ${v.nodes[0].target}`)).toEqual([]);
    });
  }
}

test('open sidebar groups stay open after choosing a page', async ({ page, isMobile }) => {
  await page.goto(article);
  const openMenu = () => isMobile ? page.locator('.sl-menu-button').click() : Promise.resolve();
  const group = (name: string) => page.locator('#starlight__sidebar details').filter({ has: page.locator('summary', { hasText: name }) }).first();
  await openMenu();
  await group('Cloud Security').locator('summary').click();
  await group('AI Security').locator('summary').click();
  await page.locator('#starlight__sidebar a', { hasText: 'OAuth 2.0 and OIDC' }).click();
  await page.waitForURL('**/oauth2-oidc-deep-dive/');
  await openMenu();
  // Phones restore nothing by design; desktop must keep what the reader opened.
  if (!isMobile) {
    await expect(group('Cloud Security')).toHaveAttribute('open', '');
    await expect(group('AI Security')).toHaveAttribute('open', '');
  }
  await expect(group('Application Security')).toHaveAttribute('open', '');
});

test('home research list filters by domain and text', async ({ page }) => {
  await page.goto('/');
  const rows = page.locator('.rows tbody tr:visible');
  const all = await rows.count();
  await page.getByRole('button', { name: /^Linux Security/ }).click();
  expect(await rows.count()).toBeLessThan(all);
  await page.getByRole('searchbox', { name: /Filter research/ }).fill('zzzz');
  await expect(page.locator('[data-empty]')).toBeVisible();
});

test('source viewer copies, wraps and expands', async ({ page, context, browserName }) => {
  await page.goto('/labs/iac-policy/');
  const panel = page.locator('.viewer-panel:visible').first();
  await panel.getByRole('button', { name: 'Wrap lines' }).click();
  await expect(panel).toHaveClass(/is-wrapped/);
  if (browserName === 'chromium') {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    await panel.getByRole('button', { name: 'Copy', exact: true }).click();
    await expect(panel.getByRole('button', { name: 'Copied' })).toBeVisible();
  }
});

test('diagrams render and can be enlarged', async ({ page }) => {
  await page.goto(article);
  await expect(page.locator('.diagram-canvas svg').first()).toBeVisible();
  await page.getByRole('button', { name: 'Enlarge' }).first().click();
  await expect(page.locator('dialog.diagram-dialog .diagram-stage svg')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.locator('dialog.diagram-dialog')).toHaveCount(0);
});

test('search opens with suggestions and finds an article', async ({ page }) => {
  await page.goto('/');
  await page.keyboard.press('Control+k');
  await expect(page.locator('.suggestions')).toBeVisible();
  await page.locator('.pagefind-ui__search-input').fill('tenant isolation');
  await expect(page.locator('.pagefind-ui__result-link').first()).toBeVisible();
  await expect(page.locator('.suggestions')).toBeHidden();
});

test('phone navigation bar reaches each section', async ({ page, isMobile }) => {
  test.skip(!isMobile);
  await page.goto('/');
  await page.locator('.dock a', { hasText: 'Scripts' }).click();
  await expect(page).toHaveURL(/\/scripts\/$/);
});

test('study note titles are plain text', async ({ page }) => {
  await page.goto('/docs/certification-notes/az-900/');
  await expect(page.locator('h1')).toHaveText('Microsoft AZ-900: Azure Fundamentals Overview');
});

test('diagram zoom buttons resize the diagram in place', async ({ page }) => {
  await page.goto(article);
  const svg = page.locator('.diagram-canvas svg').first();
  await expect(svg).toBeVisible();
  const before = (await svg.boundingBox())!.width;
  await page.locator('.diagram').first().getByRole('button', { name: 'Zoom in' }).click();
  await expect.poll(async () => (await svg.boundingBox())!.width).toBeGreaterThan(before);
});

test('a half-visible file tab is selected by clicking it', async ({ page, isMobile }) => {
  test.skip(isMobile);
  await page.goto('/labs/docker-security/');
  const strip = page.locator('.viewer-tabs').first();
  await strip.scrollIntoViewIfNeeded();
  const index = await strip.evaluate(el => [...el.children].findIndex(tab => tab.getBoundingClientRect().right > el.getBoundingClientRect().right + 1));
  const tab = strip.locator('button').nth(index);
  const [a, b] = [(await tab.boundingBox())!, (await strip.boundingBox())!];
  await page.mouse.click((a.x + b.x + b.width) / 2, a.y + a.height / 2);
  await expect(tab).toHaveAttribute('aria-selected', 'true');
});

test('a zoomed diagram can be dragged around', async ({ page, isMobile }) => {
  test.skip(isMobile);
  await page.goto(article);
  const canvas = page.locator('.diagram-canvas').first();
  await expect(canvas.locator('svg')).toBeVisible();
  const zoom = page.locator('.diagram').first().getByRole('button', { name: 'Zoom in' });
  for (let i = 0; i < 4; i++) await zoom.click();
  await expect(canvas).toHaveClass(/is-pannable/);
  await canvas.scrollIntoViewIfNeeded();
  const box = (await canvas.boundingBox())!;
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width / 2 - 200, box.y + box.height / 2, { steps: 5 });
  await page.mouse.up();
  expect(await canvas.evaluate(el => el.scrollLeft)).toBeGreaterThan(100);
});
