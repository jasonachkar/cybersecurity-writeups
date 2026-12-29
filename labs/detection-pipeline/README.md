---
id: detection-pipeline
title: Detection chain failure-injection lab
navTitle: Detection chain
domain: cloud-security
order: 100
summary: Breaks each stage from event to response on purpose and checks that canary reconciliation names the broken stage.
implementationStatus: tested
related:
  research: [cloud-detection-and-response]
sourceFiles:
  - { path: labs/detection-pipeline/pipeline.py, label: Chain model, language: python, primary: true }
  - { path: labs/detection-pipeline/test_pipeline.py, label: Failure injection, language: python }
runCommands: ['cd labs/detection-pipeline && python3 -B -m unittest -v test_pipeline']
---

# Detection chain failure-injection lab

Breaks each stage from event to response on purpose and checks that canary reconciliation names the broken stage.

## Run it

From the repository root:

```sh
cd labs/detection-pipeline && python3 -B -m unittest -v test_pipeline
```

A failing check exits non-zero. No cloud resource or real credential is used.

## What it shows

- To the analytic alone, a broken pipeline looks the same as a quiet one.
- Canary reconciliation names the broken stage.
- The archive restores events after an ingestion outage without duplicate pages.
- Failed attempts are kept and never automatically contained.
- Response is report-only first, then idempotent and reversible, and protected targets are escalated.

## What it does not show

An in-memory model. It does not run CloudTrail, Sentinel or KQL, and it says nothing about real delivery delay or connector behaviour.

## References

- [Evidence standards](../../research-methodology/evidence-standards.md)
