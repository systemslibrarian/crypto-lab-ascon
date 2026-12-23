import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { auditControlNames, formatControlNameFailures } from './control-names';

/**
 * WCAG regression gate. Deploys are already gated on the NIST KAT vectors;
 * this gates them on accessibility the same way. Scans the full page with
 * every <details> expanded, in the supported dark theme.
 */

const TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa'];

async function openAllDetails(page: Page): Promise<void> {
  await page.evaluate(() => {
    for (const details of document.querySelectorAll('details')) {
      details.open = true;
    }
  });
}

async function scan(page: Page): Promise<void> {
  // axe skips content under an opacity-0 ancestor. Panels enter with a CSS
  // animation, so a scan that lands before it finishes passes vacuously: until
  // 2026-12-17 the light Challenge scan read the panel mid-entrance and missed
  // the shared workspace falling back to its own dark palette. Scan only a
  // settled page.
  await page.waitForFunction(() =>
    document.getAnimations().every((a) => a.playState === 'finished' || a.playState === 'idle'),
  );
  const results = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  const summary = results.violations.map((v) => ({
    id: v.id,
    impact: v.impact,
    help: v.help,
    nodes: v.nodes.map((n) => n.target.join(' ')).slice(0, 5),
  }));
  expect(summary).toEqual([]);
  // axe's `label` rule accepts a bare `placeholder` as an accessible name, so a
  // deleted label can leave this gate green. See `control-names.ts`.
  const unnamed = formatControlNameFailures(await auditControlNames(page));
  expect(unnamed, 'form controls named only by placeholder/title').toEqual([]);
}

async function assertGradientContrast(page: Page, selector: string, bgColors: string[]): Promise<void> {
  const ratio = await page.evaluate(({ sel, bgColors }) => {
    function getLuminance(r: number, g: number, b: number) {
      const [rs, gs, bs] = [r, g, b].map((c) => {
        c /= 255;
        return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
      });
      return 0.2126 * rs + 0.7152 * gs + 0.0722 * bs;
    }
    function parseRGB(c: string) {
      const match = c.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)/);
      if (match) return [parseInt(match[1]), parseInt(match[2]), parseInt(match[3])];
      
      // Fallback for hex
      const ctx = document.createElement('canvas').getContext('2d')!;
      ctx.fillStyle = c;
      const computed = ctx.fillStyle;
      if (computed.startsWith('#')) {
        const r = parseInt(computed.slice(1, 3), 16);
        const g = parseInt(computed.slice(3, 5), 16);
        const b = parseInt(computed.slice(5, 7), 16);
        return [r, g, b];
      }
      return [0, 0, 0];
    }
    function getContrastRatio(c1: string, c2: string) {
      const [r1, g1, b1] = parseRGB(c1);
      const [r2, g2, b2] = parseRGB(c2);
      const l1 = getLuminance(r1, g1, b1);
      const l2 = getLuminance(r2, g2, b2);
      const lighter = Math.max(l1, l2);
      const darker = Math.min(l1, l2);
      return (lighter + 0.05) / (darker + 0.05);
    }
    
    const el = document.querySelector(sel);
    if (!el) return 99;
    const style = window.getComputedStyle(el);
    const color = style.color;
    
    let minRatio = 99;
    for (const bg of bgColors) {
      const r = getContrastRatio(color, bg);
      if (r < minRatio) minRatio = r;
    }
    return minRatio;
  }, { sel: selector, bgColors });

  expect(ratio).toBeGreaterThanOrEqual(4.5);
}

test('no WCAG A/AA violations in dark theme', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('.');
  await expect(page.locator('.cl-hero')).toBeVisible();
  await page.waitForLoadState('networkidle');
  await openAllDetails(page);
  await scan(page);
  // Dark theme bg: #05070d and #0d1320
  await assertGradientContrast(page, 'p.cl-hero-desc', ['#05070d', '#0d1320']);
});

for (const theme of ['dark', 'light'] as const) {
  test(`Challenge and Further reading have no WCAG A/AA violations in ${theme} theme`, async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    await expect(page.locator('#student-code')).toBeVisible();
    if (theme === 'light') await page.locator('html').evaluate((node) => node.setAttribute('data-theme', 'light'));
    await expect(page.locator('#further-reading')).toBeVisible();
    await openAllDetails(page);
    // The scan covers the Challenge only if the mounted panel is actually shown.
    await expect(page.locator('#challenge.student-workspace, #challenge .student-workspace').first()).toBeVisible();
    await expect(page.locator('#challenge')).toHaveCSS('opacity', '1');
    await scan(page);
  });
}

test('nonce recipient results stay accessible on a narrow screen', async ({ page }) => {
  test.setTimeout(90_000);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('.');
  await page.getByRole('button', { name: 'Encrypt Both — SAME Nonce' }).click();
  await page.getByRole('button', { name: 'Flip Message 2 Tag Bit' }).click();
  await expect(page.locator('#nr-tamper-status')).toContainText('No plaintext released.');
  await expect(page.locator('#bench-scroll')).toBeHidden();
  await page.getByRole('button', { name: 'Run Benchmark' }).click();
  await expect(page.locator('#bench-status')).toHaveText('Done.', { timeout: 60_000 });
  await expect(page.getByRole('region', { name: 'Benchmark results, scroll horizontally on small screens' })).toBeVisible();
  await scan(page);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390);
  const comparison = page.getByRole('region', { name: 'Cipher comparison, scroll horizontally on small screens' });
  await comparison.focus();
  await expect(comparison).toBeFocused();
  await page.keyboard.press('ArrowRight');
  await expect.poll(() => comparison.evaluate((element) => element.scrollLeft)).toBeGreaterThan(0);
});

