import { expect, test } from '@playwright/test';

const links = [
  ['doi:10.6028/NIST.SP.800-232', 'https://doi.org/10.6028/NIST.SP.800-232'],
  ['doi:10.1007/s00145-021-09398-9', 'https://doi.org/10.1007/s00145-021-09398-9'],
  ['doi:10.46586/tosc.v2025.i1.138-210', 'https://doi.org/10.46586/tosc.v2025.i1.138-210'],
  ['doi:10.46586/tosc.v2022.i4.120-144', 'https://doi.org/10.46586/tosc.v2022.i4.120-144'],
  ['doi:10.46586/tosc.v2021.i1.130-155', 'https://doi.org/10.46586/tosc.v2021.i1.130-155'],
  ['Official source (no DOI)', 'https://eprint.iacr.org/2023/1598'],
  ['doi:10.46586/tches.v2023.i4.344-366', 'https://doi.org/10.46586/tches.v2023.i4.344-366'],
  ['Official source (no DOI)', 'https://eprint.iacr.org/2026/1160'],
] as const;

test('Further reading is visible outside main in pinned order on initial load and with Challenge selected', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate((node) => node.closest('main'))).toBeNull();
  const rendered = section.locator('li > a');
  await expect(rendered).toHaveCount(links.length);
  await expect(rendered).toHaveText(links.map(([text]) => text));
  for (const [index, [, href]] of links.entries()) await expect(rendered.nth(index)).toHaveAttribute('href', href);
  await page.goto('./#challenge');
  await expect(page.locator('#student-code')).toBeVisible();
  await expect(section).toBeVisible();
});
