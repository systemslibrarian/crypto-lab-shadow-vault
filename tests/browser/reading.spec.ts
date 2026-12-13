import { expect, test } from '@playwright/test';

const expected = [
  ['Official source (no DOI)', 'https://spectrum.library.concordia.ca/id/eprint/975074/'],
  ['doi:10.1515/popets-2017-0035', 'https://doi.org/10.1515/popets-2017-0035'],
  ['doi:10.2478/popets-2022-0039', 'https://doi.org/10.2478/popets-2022-0039'],
  ['doi:10.17487/rfc9106', 'https://doi.org/10.17487/rfc9106'],
  ['doi:10.17487/rfc8439', 'https://doi.org/10.17487/rfc8439'],
] as const;

test('Further reading is visible on initial load outside main in pinned order', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#lecture-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(page.locator('main #lecture-reading')).toHaveCount(0);
  const links = section.locator('a');
  await expect(links).toHaveCount(expected.length);
  for (let index = 0; index < expected.length; index += 1) {
    await expect(links.nth(index)).toHaveText(expected[index]![0]);
    await expect(links.nth(index)).toHaveAttribute('href', expected[index]![1]);
  }
  await page.click('#tab-decrypt');
  await expect(section).toBeVisible();
  await page.click('#tab-challenge');
  await expect(section).toBeVisible();
});
