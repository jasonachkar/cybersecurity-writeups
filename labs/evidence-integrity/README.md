---
id: evidence-integrity
title: Release and host evidence-state lab
navTitle: Evidence integrity
domain: devsecops
order: 103
summary: Signs scanner reports and proves that lost, stale or altered evidence is never read as a clean result.
implementationStatus: tested
related:
  research: [evidence-preserving-security-pipelines, evidence-driven-host-analysis]
sourceFiles:
  - { path: labs/evidence-integrity/gate.mjs, label: Gate and host rules, language: javascript, primary: true }
  - { path: labs/evidence-integrity/gate.test.js, label: Evidence-loss tests, language: javascript }
runCommands: ['node --test labs/evidence-integrity/gate.test.js']
---

# Release and host evidence-state lab

Signs scanner reports and proves that lost, stale or altered evidence is never read as a clean result.

## Run it

From the repository root:

```sh
node --test labs/evidence-integrity/gate.test.js
```

A failing check exits non-zero. No cloud resource or real credential is used.

## What it shows

- A missing, failed, stale, duplicated, altered or wrongly signed report is incomplete, never pass.
- Changed bytes under the same version are rejected.
- Host rules keep present, absent, unknown and not-applicable apart.
- A reused process ID or a reboot is a different process.
- A finding is resolved only by positive evidence of absence.

## What it does not show

Keys are generated per run and reports are synthetic. No scanner, registry, attestation service or host collector runs.

## References

- [Evidence standards](../../research-methodology/evidence-standards.md)
