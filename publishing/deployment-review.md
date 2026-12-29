# Deployment review — 2026-11-02

> Update, 2026-12-29: the site is now built with Astro Starlight from `docs-site/`
> instead of MkDocs. The notes below about `docs-pipeline.json` and the MkDocs hook
> are historical; `docs-site/scripts/prepare-content.mjs` maps canonical Markdown
> into the site and `npm run verify:docs` builds and tests it. Publication is unchanged.

## Observed configuration

- GitHub Pages API: `build_type: legacy`, `source.branch: gh-pages`,
  `source.path: /`, custom domain `docs.jasonachkardiab.com`.
- `.github/workflows/content-quality.yml` runs quality, secret scanning and a
  canonical MkDocs build. PR runs produce artifacts without publication.
- `deploy-docs` runs only on a push to `main`, depends on all three checks, and
  downloads `verified-docs-${github.sha}`. It does not rebuild at publication.
- `scripts/publish-gh-pages.sh` replaces the isolated publication checkout with
  that artifact and commits only generated files to `gh-pages`.
- `docs-pipeline.json` and the MkDocs hook map canonical Markdown into the site;
  `publishing/content-status.json` governs route lifecycle and indexability.

These are T1 configuration observations, not evidence of a successful deployment
of the changes in this branch. The read-only Pages settings check was:

```sh
gh api repos/jasonachkar/cybersecurity-writeups/pages
```

## Workflow activation

The workflow registry reported `content-quality.yml` as `disabled_inactivity`
before hosted verification. It was re-enabled for branch validation as part of
this work. A `workflow_dispatch` against `research-depth-upgrade` exercises the
checks; the publication job still requires a push to `main`. The separate legacy
Pages workflow serves the generated `gh-pages` branch.

## Change routing

| Change | Destination |
| --- | --- |
| Research, methodology, labs, tests, navigation, build inputs | `research-depth-upgrade` → PR into `main` |
| Rendered HTML, search index, sitemap, copied assets, manifest and CNAME | CI-generated `gh-pages` commit after merge |
| Cloud resources | No deployment authorized or performed by this work |

Preserve existing URLs, lifecycle records, custom domain, search and sitemap.
Mount new source roots through both the canonical inventory and MkDocs hook.
Check the built routes and local HTML links before proposing a merge.

## References

- [Publication workflow](https://github.com/jasonachkar/cybersecurity-writeups/blob/main/.github/workflows/content-quality.yml)
- [Publication script](https://github.com/jasonachkar/cybersecurity-writeups/blob/main/scripts/publish-gh-pages.sh)
- [Content mapping](https://github.com/jasonachkar/cybersecurity-writeups/tree/main/docs-site)
