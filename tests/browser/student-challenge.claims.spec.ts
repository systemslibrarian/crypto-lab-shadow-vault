import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const LEAKY_SOLUTION = `def adversary(oracle) -> int:
    sample = oracle.container()
    return 1 if len(sample["data"]) > sample["fixed_size"] else 0
`;

async function enter(page: Page): Promise<void> {
  await page.goto('.');
  await expect(page.locator('#self-test-status')).toContainText('self-test passed', { timeout: 60_000 });
  await page.click('#tab-challenge');
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(page.locator('#student-code')).toBeVisible();
}

async function selectLeaky(page: Page): Promise<void> {
  await page.locator('#student-exercise').selectOption('leaky-length');
}

async function runBatch(page: Page, trials: number): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  const state = page.locator('#student-state');
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, { timeout: 180_000 });
  if (await state.getAttribute('data-state') === 'error') {
    throw new Error(`Challenge run failed: ${await state.innerText()}`);
  }
  await expect(state).toHaveAttribute('data-state', 'complete');
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function expectComplete(page: Page): Promise<void> {
  const state = page.locator('#student-state');
  await expect(state).toHaveAttribute('data-state', /^(complete|error)$/, { timeout: 180_000 });
  if (await state.getAttribute('data-state') === 'error') {
    throw new Error(`Challenge run failed: ${await state.innerText()}`);
  }
}

test.describe('Python Challenge', () => {
  test.describe.configure({ mode: 'serial' });
  test.setTimeout(300_000);

  test('standard identity, order, lazy runtime and legacy deep links remain exact', async ({ page }) => {
    const pythonRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pythonRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await page.click('#tab-challenge');
    await expect(page.locator('#challenge h2')).toHaveText('Challenge');
    await expect(page.locator('#tab-challenge')).toHaveText('Challenge');
    await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-controls', 'challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Distinguish');
    await expect(page.locator('.challenge-level')).toHaveText('Intermediate');
    await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator('#student-code')).toHaveValue(/^def adversary\(oracle\) -> int:/);
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
      nodes.map((node) => (node as HTMLElement).dataset.challengePart),
    )).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'shadow-vault-python-kit.zip');
    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('#student-code')).toBeVisible();
    }
    expect(pythonRequests).toEqual([]);
  });

  test('the leaky marker is exact while the honest constant is the fair-prior control', async ({ page }) => {
    await enter(page);
    await selectLeaky(page);
    await page.locator('#student-code').fill(LEAKY_SOLUTION);
    expect(await runBatch(page, 10)).toBe(10);
    await expect(page.locator('#student-success')).toHaveAttribute('data-value', '1');

    await page.locator('#student-exercise').selectOption('honest');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n');
    await runBatch(page, 10);
    await expect(page.locator('#student-completed')).toHaveText('10');
  });

  test('edits retire results, no-op events preserve them, reruns are fresh, and duplicates are ignored', async ({ page }) => {
    await enter(page);
    await selectLeaky(page);
    await page.locator('#student-code').fill(LEAKY_SOLUTION);
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await page.locator('#student-run').dispatchEvent('click');
    await expectComplete(page);
    await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click();
    await expectComplete(page);
    const second = await page.locator('#student-state').getAttribute('data-run-id');
    expect(second).not.toBe(first);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 1\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
  });

  test('fail-closed errors identify wrong types, oracle refusal, exception, timeout and oversized sharing', async ({ page }) => {
    await enter(page);
    await selectLeaky(page);
    for (const [source, message] of [
      ['def adversary(oracle) -> int:\n    return 2\n', 'must return the number 0 or 1'],
      ['def adversary(oracle) -> int:\n    oracle.container()\n    oracle.container()\n    return 0\n', 'container may be called once'],
      ["def adversary(oracle) -> int:\n    oracle.container('x')\n    return 0\n", 'container takes no argument'],
      ["def adversary(oracle) -> int:\n    try:\n        oracle.container('x')\n    except Exception:\n        pass\n    s = oracle.container()\n    return 1 if len(s['data']) > s['fixed_size'] else 0\n", 'container takes no argument'],
      ["def adversary(oracle) -> int:\n    raise ValueError('student boom')\n", 'student boom'],
    ] as const) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    while True:\n        pass\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('time limit');
    await page.locator('#student-code').fill(LEAKY_SOLUTION);
    await runBatch(page, 10);
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\ndef adversary(oracle) -> int:\n    return 0\n`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  });

  test('runtime-load failure names the cause, links the kit, and recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
    await enter(page);
    await selectLeaky(page);
    await page.locator('#student-code').fill(LEAKY_SOLUTION);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 });
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'shadow-vault-python-kit.zip');
    await page.unroute('**/pyodide/**');
    expect(await runBatch(page, 10)).toBe(10);
  });

  test('Share my solution puts only code in the fragment and never auto-runs it', async ({ page, context }) => {
    await enter(page);
    await selectLeaky(page);
    const source = 'def adversary(oracle) -> int:\n    return 1  # shared\n';
    await page.locator('#student-code').fill(source);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').inputValue();
    const url = new URL(link);
    expect(url.search).toBe('');
    expect(url.hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on('request', (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expect(second.locator('#student-code')).toHaveValue(source);
    await expect(second.locator('#student-exercise')).toHaveValue('leaky-length');
    await expect(second.locator('#student-share-status')).toContainText('It has not been run');
    await expect(second.locator('#student-attempted')).toHaveText('0');
    expect(requests.some((request) => request.includes('share='))).toBe(false);
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);
  });

  test('the time between games does not reveal the hidden bit', async ({ page }) => {
    // Before the fix only the hidden world ran Argon2id, and this program won 19 of 20 games.
    // Now both worlds do the same work, so its wins follow Binomial(20, 1/2): 18 or more
    // happens with chance 211/1048576 (about 0.0002).
    const timing = [
      'import sys, time',
      'def adversary(oracle) -> int:',
      '    now = time.perf_counter()',
      "    state = sys.modules.setdefault('_timing_state', type(sys)('_timing_state'))",
      "    gaps = state.__dict__.setdefault('gaps', [])",
      "    last = state.__dict__.get('last')",
      '    oracle.container()',
      '    guess = 0',
      '    if last is not None:',
      '        gaps.append(now - last)',
      '        guess = 1 if now - last > sorted(gaps)[len(gaps) // 2] else 0',
      '    state.last = time.perf_counter()',
      '    return guess',
      '',
    ].join('\n');
    await enter(page);
    await page.locator('#student-exercise').selectOption('honest');
    await page.locator('#student-code').fill(timing);
    expect(await runBatch(page, 20)).toBeLessThanOrEqual(17);
  });

  test('a hidden browser tab keeps the student program but still clears the vault fields', async ({ page }) => {
    await page.clock.install();
    await page.goto('.');
    await page.fill('#real-message', 'a vault secret');
    await page.click('#tab-challenge');
    const source = 'def adversary(oracle) -> int:\n    return 1  # my own work\n';
    await page.locator('#student-code').fill(source);
    const visibility = (state: 'hidden' | 'visible') => page.evaluate((value) => {
      Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => value });
      document.dispatchEvent(new Event('visibilitychange'));
    }, state);
    await visibility('hidden');
    await page.clock.runFor(5 * 60 * 1000 + 1000);
    await visibility('visible');
    await expect(page.locator('#real-message')).toHaveValue('');
    await expect(page.locator('#student-code')).toHaveValue(source);
  });

  test('the callout link shows the Challenge heading below the sticky top bar', async ({ page }) => {
    await page.goto('.');
    await page.locator('.challenge-callout a').click();
    await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
    await expect.poll(async () => {
      const bar = await page.locator('header.cl-topbar').boundingBox();
      const heading = await page.locator('#challenge h2').boundingBox();
      return bar && heading ? heading.y - (bar.y + bar.height) : -1;
    }).toBeGreaterThanOrEqual(0);
    const margin = await page.locator('#challenge').evaluate((node) => getComputedStyle(node).scrollMarginTop);
    expect(Number.parseFloat(margin)).toBeGreaterThan(0);
  });

  test('the Python hints describe the oracle without giving away the leaky answer', async ({ page }) => {
    await enter(page);
    for (const id of ['honest', 'leaky-length']) {
      await page.locator('#student-exercise').selectOption(id);
      await expect(page.locator('#student-code-help')).toHaveText('oracle.container() returns {"data": bytes, "fixed_size": 4096}. Call it once, with no argument. Return 0 (random filler) or 1 (hidden container).');
      // The card asks for a prediction first, so the text beside the empty results explains only the scale.
      await expect(page.locator('#student-stat-explanation')).toHaveText('Success rate: the share of games you guessed right. Advantage: 2 × success rate − 1. An advantage near 0 is no better than a coin flip; an advantage of 1 means right in every game.');
      await page.locator('#student-reset').click();
      await expect(page.locator('#student-code')).not.toHaveValue(/len\(/);
    }
  });

  for (const viewport of [{ width: 1280, height: 900 }, { width: 380, height: 800 }]) {
    test(`Challenge result and error pass accessibility at ${viewport.width}px`, async ({ page }) => {
      await page.setViewportSize(viewport);
      await enter(page);
      await selectLeaky(page);
      await page.locator('#student-code').fill(LEAKY_SOLUTION);
      expect(await runBatch(page, 10)).toBe(10);
      const complete = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
      expect(complete.violations).toEqual([]);
      await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 2\n');
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      const error = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
      expect(error.violations).toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth)).toBeLessThanOrEqual(1);
    });
  }
});
