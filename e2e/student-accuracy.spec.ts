import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('ordinary authenticated text retains U+FEFF and the lesson fits at 320px', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 850 });
  await page.goto('./');
  await page.evaluate(() => document.fonts.ready);
  const message = '\uFEFFLibrary';
  await page.locator('#aead-pt').fill(message);
  await page.locator('#btn-encrypt').click();
  await page.locator('#btn-decrypt').click();
  expect(await page.locator('#aead-status').textContent()).toBe(`Decryption valid ✓: ${message}`);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);

  await expect(page.locator('.badges')).toContainText('Ascon reference vectors');
  await page.locator('#quiz-item-1 input[type="radio"]').nth(1).check();
  await page.locator('#quiz-check').click();
  await expect(page.locator('#quiz-feedback-1')).toContainText('Finalization produces the tag from the keyed x3 and x4');
  const scan = await new AxeBuilder({ page }).include('#aead-status').include('#quiz-item-1')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(scan.violations).toEqual([]);
});
