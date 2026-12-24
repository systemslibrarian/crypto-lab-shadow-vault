import { expect, test } from '@playwright/test';

const expected = [
  ['Official source (no DOI)', 'https://spectrum.library.concordia.ca/id/eprint/975074/'],
  ['doi:10.1145/2660267.2660313', 'https://doi.org/10.1145/2660267.2660313'],
  ['doi:10.1515/popets-2017-0035', 'https://doi.org/10.1515/popets-2017-0035'],
  ['doi:10.1145/3576915.3623126', 'https://doi.org/10.1145/3576915.3623126'],
  ['doi:10.56553/popets-2024-0123', 'https://doi.org/10.56553/popets-2024-0123'],
  ['doi:10.2478/popets-2022-0039', 'https://doi.org/10.2478/popets-2022-0039'],
  ['doi:10.17487/rfc9106', 'https://doi.org/10.17487/rfc9106'],
  ['doi:10.17487/rfc8439', 'https://doi.org/10.17487/rfc8439'],
] as const;

test('Further reading is visible on initial load outside main in pinned order', async ({ page }) => {
  await page.goto('.');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  const links = section.locator('a');
  await expect(links).toHaveCount(expected.length);
  await expect(section.locator('ul > li')).toHaveCount(expected.length);
  for (let index = 0; index < expected.length; index += 1) {
    await expect(links.nth(index)).toHaveText(expected[index]![0]);
    await expect(links.nth(index)).toHaveAttribute('href', expected[index]![1]);
  }
  await page.click('#tab-decrypt');
  await expect(section).toBeVisible();
  await page.click('#tab-challenge');
  await expect(section).toBeVisible();
});

test('the old reading address lands on Further reading, clear of the sticky top bar', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  for (const anchor of ['lecture-reading', 'further-reading']) {
    await page.goto('about:blank');
    await page.goto(`./#${anchor}`);
    await expect(page).toHaveURL(/#further-reading$/);
    const heading = page.locator('#further-reading-title');
    await expect(heading).toBeInViewport();
    const bar = await page.locator('.cl-topbar').evaluate((node) => node.getBoundingClientRect().bottom);
    expect(await heading.evaluate((node) => node.getBoundingClientRect().top)).toBeGreaterThanOrEqual(bar);
  }
});
