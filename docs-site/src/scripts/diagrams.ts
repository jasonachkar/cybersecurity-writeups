import mermaid from 'mermaid';
import { icons } from '../icons';
import { dragToScroll } from './drag';

const iconButton = (label: string, icon: string, attributes = '') => `<button type="button" class="icon-button" aria-label="${label}" title="${label}" ${attributes}>${icon}</button>`;

let sequence = 0;
const dark = () => document.documentElement.dataset.theme === 'dark';

async function draw(figure: HTMLElement) {
  const source = figure.dataset.source!;
  const [paper, ink, line, wash] = dark() ? ['#1c1c1e', '#ececec', '#9a9aa2', '#27272a'] : ['#ffffff', '#0a0a0a', '#5c6066', '#f5f5f6'];
  mermaid.initialize({
    startOnLoad: false, securityLevel: 'strict', theme: 'base', fontFamily: "'Archivo Variable', sans-serif",
    themeVariables: {
      background: paper, primaryColor: wash, primaryTextColor: ink, primaryBorderColor: ink, lineColor: line,
      secondaryColor: paper, tertiaryColor: paper, textColor: ink, edgeLabelBackground: paper,
      clusterBkg: paper, clusterBorder: line, actorBkg: wash, actorBorder: ink, noteBkgColor: wash, noteBorderColor: line, noteTextColor: ink,
    },
  });
  const { svg } = await mermaid.render(`diagram-${++sequence}`, source);
  figure.querySelector('.diagram-canvas')!.innerHTML = svg;
}

function enlarge(figure: HTMLElement) {
  const dialog = document.createElement('dialog');
  dialog.className = 'diagram-dialog';
  dialog.setAttribute('aria-label', figure.dataset.label!);
  dialog.innerHTML = `<div class="diagram-tools">${iconButton('Zoom out', icons.zoomOut, 'data-zoom="-1"')}${iconButton('Zoom in', icons.zoomIn, 'data-zoom="1"')}${iconButton('Close', icons.close, 'data-close')}</div><div class="diagram-stage" tabindex="0"></div>`;
  const stage = dialog.querySelector<HTMLElement>('.diagram-stage')!;
  stage.innerHTML = figure.querySelector('.diagram-canvas')!.innerHTML;
  const svg = stage.querySelector('svg')!;
  const natural = svg.viewBox.baseVal.width || 900;
  let zoom = 1;
  const apply = () => { svg.style.maxWidth = 'none'; svg.style.width = `${natural * zoom}px`; svg.style.height = 'auto'; };
  dialog.addEventListener('click', event => {
    const button = (event.target as Element).closest('button');
    if (button?.hasAttribute('data-close')) dialog.close();
    else if (button?.dataset.zoom) { zoom = Math.min(3, Math.max(0.4, zoom + Number(button.dataset.zoom) * 0.25)); apply(); }
  });
  dialog.addEventListener('close', () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  apply();
  dragToScroll(stage);
}

export async function start() {
  const figures = [...document.querySelectorAll<HTMLElement>('.diagram')];
  for (const figure of figures) {
    figure.dataset.source = figure.querySelector('.mermaid-source')!.textContent!;
    figure.innerHTML = `<figcaption><span></span><div class="diagram-actions">${iconButton('Zoom out', icons.zoomOut, 'data-zoom="-1"')}${iconButton('Zoom in', icons.zoomIn, 'data-zoom="1"')}${iconButton('Enlarge', icons.enlarge, 'data-enlarge')}</div></figcaption><div class="diagram-canvas" role="img" tabindex="0"></div>`;
    figure.querySelector('figcaption span')!.textContent = figure.dataset.label!;
    let zoom = 1;
    figure.querySelector('figcaption')!.addEventListener('click', event => {
      const button = (event.target as Element).closest('button');
      if (button?.hasAttribute('data-enlarge')) enlarge(figure);
      else if (button?.dataset.zoom) {
        const svg = figure.querySelector<SVGSVGElement>('.diagram-canvas svg');
        if (!svg) return;
        // Zoom relative to the fitted size; the canvas scrolls once the diagram is wider than it.
        svg.dataset.fitted ??= String(svg.getBoundingClientRect().width);
        zoom = Math.min(3, Math.max(0.5, zoom + Number(button.dataset.zoom) * 0.25));
        svg.style.maxWidth = 'none';
        svg.style.width = `${Number(svg.dataset.fitted) * zoom}px`;
      }
    });
    dragToScroll(figure.querySelector<HTMLElement>('.diagram-canvas')!);
    figure.querySelector('.diagram-canvas')!.setAttribute('aria-label', figure.dataset.label!);
  }
  await document.fonts.ready;
  for (const figure of figures) await draw(figure).catch(error => console.error(error));
  document.addEventListener('themechange', async () => { for (const figure of figures) await draw(figure); });
}
