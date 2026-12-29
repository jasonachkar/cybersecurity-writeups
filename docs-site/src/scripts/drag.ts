// Mouse drag scrolls an overflowing region. Touch and trackpads already scroll natively.
export function dragToScroll(region: HTMLElement) {
  let from: { x: number; y: number; left: number; top: number } | null = null;
  let dragged = false;

  const mark = () => region.classList.toggle('is-pannable', region.scrollWidth - region.clientWidth > 1 || region.scrollHeight - region.clientHeight > 1);
  new ResizeObserver(mark).observe(region);
  new MutationObserver(mark).observe(region, { subtree: true, childList: true, attributes: true, attributeFilter: ['style'] });

  region.addEventListener('pointerdown', event => {
    dragged = false;
    if (event.pointerType !== 'mouse' || event.button !== 0 || !region.classList.contains('is-pannable')) return;
    // Stops text selection and the focus scroll that would move a half-visible tab mid-click.
    event.preventDefault();
    from = { x: event.clientX, y: event.clientY, left: region.scrollLeft, top: region.scrollTop };
  });
  window.addEventListener('pointermove', event => {
    if (!from) return;
    const x = event.clientX - from.x;
    const y = event.clientY - from.y;
    if (!dragged && Math.hypot(x, y) < 6) return;
    dragged = true;
    region.classList.add('is-dragging');
    region.scrollLeft = from.left - x;
    region.scrollTop = from.top - y;
  });
  window.addEventListener('pointerup', () => { from = null; region.classList.remove('is-dragging'); });
  region.addEventListener('click', event => { if (dragged) event.stopPropagation(); }, true);
}
