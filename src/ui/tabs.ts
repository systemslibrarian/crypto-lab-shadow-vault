/**
 * Tab switching — Encrypt / Decrypt / Challenge tabs and deep links.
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
      tab.classList.toggle('border-vault-crimson', isActive);
      tab.classList.toggle('text-vault-text', isActive);
      tab.classList.toggle('border-transparent', !isActive);
      tab.classList.toggle('text-vault-text-dim', !isActive);
      panels[i].classList.toggle('hidden', !isActive);
    });
    if (focus) tabs[index].focus();
  }

  tabEncrypt.addEventListener('click', () => activate(0));
  tabDecrypt.addEventListener('click', () => activate(1));
  tabChallenge.addEventListener('click', () => activate(2));

  // Keyboard navigation per WAI-ARIA tabs pattern
  tabs.forEach((tab, index) => {
    tab.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
        e.preventDefault();
        const next = e.key === 'ArrowRight'
          ? (index + 1) % tabs.length
          : (index - 1 + tabs.length) % tabs.length;
        activate(next);
      }
    });
  });

  function activateHash(): void {
    const legacy = location.hash === '#student-adversary' || location.hash === '#attack-challenge';
    if (!legacy && location.hash !== '#challenge' && !location.hash.startsWith('#share=')) return;
    if (legacy) history.replaceState(null, '', '#challenge');
    activate(2, false);
    requestAnimationFrame(() => document.getElementById('challenge')?.scrollIntoView());
  }

  window.addEventListener('hashchange', activateHash);
  activateHash();
}
