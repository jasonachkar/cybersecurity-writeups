// Headings rendered by components (lab source, script entries) also belong in "On this page".
import { defineRouteMiddleware } from '@astrojs/starlight/route-data';
import catalog from './generated/catalog.json';

export const onRequest = defineRouteMiddleware(context => {
  const { toc, id } = context.locals.starlightRoute;
  const item: any = (catalog.bySlug as Record<string, any>)[id];
  if (!toc || !item) return;
  const entry = (slug: string, text: string) => ({ depth: 2, slug, text, children: [] });
  if (item.kind === 'lab') toc.items.splice(1, 0, entry('implementation', 'Implementation'));
  if (item.kind === 'script-category') toc.items.push(...item.scripts.map((script: any) => entry(`${script.id}-heading`, script.title)));
});
