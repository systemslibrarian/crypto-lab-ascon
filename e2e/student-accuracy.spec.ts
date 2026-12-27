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

test('changing an AEAD input retires the authentication result', async ({ page }) => {
  await page.goto('./');
  const status = page.locator('#aead-status');
  const tag = page.locator('#aead-tag');
  const ciphertext = page.locator('#aead-ct');

  for (const input of [
    '#aead-key', '#aead-nonce', '#aead-ad', '#aead-pt', '#gen-key', '#gen-nonce',
  ]) {
    await page.locator('#gen-nonce').click();
    await page.locator('#btn-encrypt').click();
    await page.locator('#btn-decrypt').click();
    await expect(status).toContainText('Decryption valid');
    const previousTag = await tag.inputValue();
    const previousCiphertext = await ciphertext.inputValue();

    const control = page.locator(input);
    if (input.startsWith('#gen-')) {
      await control.click();
    } else if (input === '#aead-key' || input === '#aead-nonce') {
      const value = await control.inputValue();
      const changedDigit = value[0] === '0' ? '1' : '0';
      await control.fill(changedDigit + value.slice(1));
    } else {
      await control.fill(await control.inputValue() + ' updated');
    }

    await expect(status).toHaveText('Inputs changed. The ciphertext and tag still come from the previous run.');
    await expect(status).toHaveClass('status neutral');
    await expect(tag).toHaveValue(previousTag);
    await expect(ciphertext).toHaveValue(previousCiphertext);
  }

  await page.locator('#btn-decrypt').click();
  await expect(status).toHaveText('TAMPER DETECTED ✗');
});

test('XOF comparison follows the message and compares exactly 32 bytes', async ({ page }) => {
  await page.goto('./');
  const input = page.locator('#xof-input');
  const output = page.locator('#xof-output');
  const note = page.locator('#xof-note');
  const compare = page.locator('#xof-vs-hash');

  await compare.click();
  const original = await output.inputValue();
  await expect(note).toContainText(original);

  await page.locator('#xof-len').focus();
  await page.keyboard.press('End');
  await expect(output).toHaveValue(new RegExp(`^${original}[a-f0-9]{64}$`));
  await expect(note).toContainText(original);

  await input.fill('');
  await expect(note).toBeEmpty();
  await compare.click();
  // First 32 bytes of the empty-message vector in LWC_XOF_KAT_128_512.txt.
  const emptyXof = '473d5e6164f58b39dfd84aacdb8ae42ec2d91fed33388ee0d960d9b3993295c6';
  await expect(output).toHaveValue(new RegExp(`^${emptyXof}[a-f0-9]{64}$`));
  await expect(note).toContainText(`XOF128[0:32]:  ${emptyXof}`);
  await expect(note).toContainText('Record the algorithm name alongside the digest.');

  const scan = await new AxeBuilder({ page }).include('#exhibit-xof')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
  expect(scan.violations).toEqual([]);
});
