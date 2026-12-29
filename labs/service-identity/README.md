---
id: service-identity
title: Mutual TLS and audience-bound token lab
navTitle: Service and user identity
domain: appsec
order: 101
summary: Runs a backend over real mutual TLS that requires both a workload certificate and an audience-bound user token.
implementationStatus: tested
related:
  research: [api-microservices-threat-modeling]
sourceFiles:
  - { path: labs/service-identity/services.mjs, label: Backend and token checks, language: javascript, primary: true }
  - { path: labs/service-identity/services.test.js, label: Substitution and bypass tests, language: javascript }
runCommands: ['node --test labs/service-identity/services.test.js']
---

# Mutual TLS and audience-bound token lab

Runs a backend over real mutual TLS that requires both a workload certificate and an audience-bound user token.

## Run it

From the repository root:

```sh
node --test labs/service-identity/services.test.js
```

A failing check exits non-zero. No cloud resource or real credential is used.

## What it shows

- No certificate, or one from another authority, fails at the handshake.
- A trusted certificate is authentication, not permission.
- A workload certificate carries no user identity, and spoofed identity headers are ignored.
- Wrong audience, issuer, expiry, key or algorithm is rejected.
- A valid identity is still denied another tenant’s object.

## What it does not show

A throwaway certificate authority and a minimal token check written for the lab. No service mesh, SPIFFE, token exchange, revocation or key rotation. Use a maintained token library in real code.

## References

- [Evidence standards](../../research-methodology/evidence-standards.md)
