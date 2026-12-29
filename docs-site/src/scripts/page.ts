// Source viewer, tables, focus mode and diagrams.
import { icons } from '../icons';
import { dragToScroll } from './drag';

document.querySelectorAll<HTMLElement>('[data-viewer]').forEach(viewer => {
  const tabs = [...viewer.querySelectorAll<HTMLButtonElement>('[role="tab"]')];
  const panels = [...viewer.querySelectorAll<HTMLElement>('.viewer-panel')];
  const select = (index: number) => {
    tabs.forEach((tab, i) => { tab.setAttribute('aria-selected', String(i === index)); tab.tabIndex = i === index ? 0 : -1; });
    panels.forEach((panel, i) => { panel.hidden = i !== index; });
    const tab = tabs[index];
    const row = tab.parentElement!;
    const offset = tab.getBoundingClientRect().left - row.getBoundingClientRect().left;
    row.scrollBy({ left: offset - (row.clientWidth - tab.offsetWidth) / 2, behavior: 'smooth' });
  };
  tabs.forEach((tab, i) => {
    tab.addEventListener('click', () => select(i));
    tab.addEventListener('keydown', event => {
      const next = { ArrowRight: (i + 1) % tabs.length, ArrowLeft: (i - 1 + tabs.length) % tabs.length, Home: 0, End: tabs.length - 1 }[event.key];
      if (next === undefined) return;
      event.preventDefault();
      select(next);
      tabs[next].focus();
    });
  });
  // File tabs scroll with arrows, swipe, trackpad or mouse drag.
  const strip = viewer.querySelector<HTMLElement>('.viewer-tabs');
  if (strip) {
    const [left, right] = viewer.querySelectorAll<HTMLButtonElement>('.tab-arrow');
    const update = () => {
      const overflow = strip.scrollWidth - strip.clientWidth > 1;
      left.hidden = right.hidden = !overflow;
      left.disabled = strip.scrollLeft <= 1;
      right.disabled = strip.scrollLeft >= strip.scrollWidth - strip.clientWidth - 1;
    };
    strip.addEventListener('scroll', update, { passive: true });
    new ResizeObserver(update).observe(strip);
    document.fonts.ready.then(update);
    [left, right].forEach(arrow => arrow.addEventListener('click', () => strip.scrollBy({ left: Number(arrow.dataset.scroll) * strip.clientWidth * 0.6, behavior: 'smooth' })));
    dragToScroll(strip);
  }
  viewer.addEventListener('click', event => {
    const button = (event.target as Element).closest('button');
    const panel = button?.closest<HTMLElement>('.viewer-panel');
    if (!button || !panel) return;
    if (button.hasAttribute('data-copy')) {
      const text = [...panel.querySelectorAll('.ec-line .code')].map(line => line.textContent!.replace(/\n$/, '')).join('\n');
      const status = viewer.querySelector('[data-status]')!;
      navigator.clipboard.writeText(text).then(
        () => { button.innerHTML = icons.check; button.ariaLabel = button.title = 'Copied'; status.textContent = 'Source copied'; },
        () => { status.textContent = 'Copy unavailable; open Raw instead'; },
      ).finally(() => setTimeout(() => { button.innerHTML = icons.copy; button.ariaLabel = button.title = 'Copy'; }, 1600));
    } else if (button.hasAttribute('data-wrap')) {
      const on = !panel.classList.contains('is-wrapped');
      panel.classList.toggle('is-wrapped', on);
      button.setAttribute('aria-pressed', String(on));
    } else if (button.hasAttribute('data-expand')) {
      const on = !panel.classList.contains('is-expanded');
      panel.classList.toggle('is-expanded', on);
      button.setAttribute('aria-expanded', String(on));
      button.textContent = on ? 'Show less' : 'Show all';
    }
  });
});

const focusButton = document.querySelector<HTMLButtonElement>('[data-focus-mode]');
const setFocus = (on: boolean) => {
  document.documentElement.toggleAttribute('data-focus', on);
  sessionStorage.setItem('docs-focus', String(on));
  if (!focusButton) return;
  focusButton.setAttribute('aria-pressed', String(on));
  focusButton.textContent = on ? 'Exit focus mode' : 'Focus mode';
};
if (focusButton) {
  setFocus(sessionStorage.getItem('docs-focus') === 'true');
  focusButton.addEventListener('click', () => setFocus(focusButton.getAttribute('aria-pressed') !== 'true'));
  document.addEventListener('keydown', event => { if (event.key === 'Escape' && !document.querySelector('dialog[open]')) setFocus(false); });
}

// Anything that can scroll sideways has to be reachable from the keyboard.
document.querySelectorAll<HTMLTableElement>('.sl-markdown-content table').forEach(table => {
  if (table.closest('.not-content')) return;
  const frame = Object.assign(document.createElement('div'), { className: 'table-wrap', tabIndex: 0 });
  table.before(frame);
  frame.append(table);
});
document.querySelectorAll<HTMLElement>('.sl-markdown-content pre:not(.viewer pre)').forEach(region => { region.tabIndex = 0; });

if (document.querySelector('.diagram')) import('./diagrams.ts').then(module => module.start());
