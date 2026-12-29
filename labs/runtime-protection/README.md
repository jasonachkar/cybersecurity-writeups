---
id: runtime-protection
title: Layered runtime protection bypass lab
navTitle: Layered runtime protection
domain: appsec
order: 99
summary: Puts an edge filter and an in-process guard in front of a real HTTP application and attacks each with the bypasses it cannot see.
implementationStatus: tested
related:
  research: [runtime-protection-rasp-waf]
sourceFiles:
  - { path: labs/runtime-protection/layers.mjs, label: Edge, guard and application, language: javascript, primary: true }
  - { path: labs/runtime-protection/layers.test.js, label: Bypass tests, language: javascript }
runCommands: ['node --test labs/runtime-protection/layers.test.js']
---

# Layered runtime protection bypass lab

Puts an edge filter and an in-process guard in front of a real HTTP application and attacks each with the bypasses it cannot see.

## Run it

From the repository root:

```sh
node --test labs/runtime-protection/layers.test.js
```

A failing check exits non-zero. No cloud resource or real credential is used.

## What it shows

- Count mode records a match without changing the response.
- Double encoding and duplicate parameters pass the edge filter and reach the application.
- A body size limit on inspection is a bypass unless oversize requests are refused.
- An alternate ingress never meets the edge filter.
- The in-process guard catches the decoded value but not an uninstrumented path.
- Neither layer stops a clean cross-tenant request; only application authorization does.

## What it does not show

The filter is a deliberately small stand-in, not a WAF product, and the guard is not a RASP agent. No eBPF or Tetragon policy is loaded.

## References

- [Evidence standards](../../research-methodology/evidence-standards.md)
