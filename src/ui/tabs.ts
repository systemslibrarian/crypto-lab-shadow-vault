/**
 * The exhibit strip — Encrypt / Decrypt / Challenge tabs — and deep links.
 */
export function initTabs(): void {
  const tabEncrypt = document.getElementById('tab-encrypt')!;
  const tabDecrypt = document.getElementById('tab-decrypt')!;
  const tabChallenge = document.getElementById('tab-challenge')!;
  const panelEncrypt = document.getElementById('panel-encrypt')!;
  const panelDecrypt = document.getElementById('panel-decrypt')!;
  const panelChallenge = document.getElementById('panel-challenge')!;
  tabChallenge.setAttribute('aria-controls', 'challenge');

  const tabs = [tabEncrypt, tabDecrypt, tabChallenge];
  const panels = [panelEncrypt, panelDecrypt, panelChallenge];

  function activate(index: number, focus = true) {
    tabs.forEach((tab, i) => {
      const isActive = i === index;
      tab.setAttribute('aria-selected', String(isActive));
      tab.setAttribute('tabindex', isActive ? '0' : '-1');
      panels[i].classList.toggle('hidden', !isActive);
    });
    if (focus) tabs[index].focus();
  }

  /**
   * A pointer click on a cell of the strip brings the top of the panel it opened to
   * just under the sticky top bar. Keyboard activation (Enter or Space, a click with
   * `detail` 0) and the arrow keys do not scroll, so the focused tab stays in view.
   */
  function showPanelTop(index: number): void {
    const bar = document.querySelector<HTMLElement>('.cl-topbar')?.offsetHeight ?? 0;
    const top = panels[index].getBoundingClientRect().top + window.scrollY - bar - 12;
    window.scrollTo({ top: Math.max(0, top) });
  }

  // Click and keyboard navigation per WAI-ARIA tabs pattern
  tabs.forEach((tab, index) => {
    tab.addEventListener('click', (e) => {
      activate(index);
      if (e.detail > 0) showPanelTop(index);
    });
    tab.addEventListener('keydown', (e) => {
      let next: number;
      if (e.key === 'ArrowRight') next = (index + 1) % tabs.length;
      else if (e.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
      else if (e.key === 'Home') next = 0;
      else if (e.key === 'End') next = tabs.length - 1;
      else return;
      e.preventDefault();
      activate(next);
    });
  });

  function activateHash(): void {
    const legacy = location.hash === '#student-adversary' || location.hash === '#attack-challenge';
    if (!legacy && location.hash !== '#challenge' && !location.hash.startsWith('#share=')) return;
    if (legacy) history.replaceState(null, '', '#challenge');
    activate(2, false);
    requestAnimationFrame(() => document.getElementById('challenge')?.scrollIntoView());
  }

  /** Further reading's address was #lecture-reading; links shared with it still land there. */
  function showReadingHash(): void {
    if (location.hash === '#lecture-reading') history.replaceState(null, '', '#further-reading');
    if (location.hash !== '#further-reading') return;
    requestAnimationFrame(() => document.getElementById('further-reading')?.scrollIntoView());
  }

  window.addEventListener('hashchange', activateHash);
  window.addEventListener('hashchange', showReadingHash);
  activateHash();
  showReadingHash();
}
