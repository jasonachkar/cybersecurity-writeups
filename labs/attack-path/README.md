---
id: attack-path
title: Evidence-backed attack-path analyzer lab
navTitle: Attack-path analyzer
domain: threat-intel
order: 97
summary: Judges each edge of an attack path from dated evidence, keeps unknowns unknown, and finds the earliest independent control break.
implementationStatus: tested
related:
  research: [attack-path-analysis]
sourceFiles:
  - { path: labs/attack-path/analyzer.mjs, label: Analyzer, language: javascript, primary: true }
  - { path: labs/attack-path/tests/analyzer.test.js, label: Adversarial tests, language: javascript }
  - { path: labs/attack-path/scenarios/ci-to-deploy.json, label: CI to deployment scenario, language: json }
runCommands: ['node --test labs/attack-path/tests/analyzer.test.js']
---

# Evidence-backed attack-path analyzer lab

Judges each edge of an attack path from dated evidence, keeps unknowns unknown, and finds the earliest independent control break.

## Run it

From the repository root:

```sh
node --test labs/attack-path/tests/analyzer.test.js
```

A failing check exits non-zero. No cloud resource or real credential is used.

## What it shows

- A current denial on any edge, in any dimension, breaks the path.
- Missing, unsourced, future-dated or stale evidence is unknown, not exploitable.
- Configuration alone can rule a step out but cannot demonstrate it.
- Network and identity reachability are judged separately.
- A denial on one route does not hide a second open route.
- A denied case that stops being denied raises a drift alert.

## What it does not show

The scenarios are synthetic facts written for this lab. Nothing is collected from a real cloud, cluster or repository, so the lab tests the method, not any environment.

## References

- [Evidence standards](../../research-methodology/evidence-standards.md)
