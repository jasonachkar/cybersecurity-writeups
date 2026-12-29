---
id: secret-rotation
title: Rotation, expiry and revocation lab
navTitle: Secret rotation
domain: devsecops
order: 102
summary: Shows on a real PostgreSQL server that retiring or expiring a credential does not end the sessions it already opened.
implementationStatus: tested
related:
  research: [secrets-management]
sourceFiles:
  - { path: labs/secret-rotation/run.sh, label: Lab script, language: bash, primary: true }
runCommands: ['bash labs/secret-rotation/run.sh']
---

# Rotation, expiry and revocation lab

Shows on a real PostgreSQL server that retiring or expiring a credential does not end the sessions it already opened.

## Run it

From the repository root:

```sh
bash labs/secret-rotation/run.sh
```

A failing check exits non-zero. No cloud resource or real credential is used.

## What it shows

- Old and new credentials can overlap during cutover.
- Disabling a login refuses new connections but the open session keeps working.
- Revocation is complete only once sessions are terminated.
- Password expiry limits new logins; a session opened inside the window survives it.
- A wrong password is rejected, which proves authentication is actually enforced.

## What it does not show

PostgreSQL roles stand in for a secrets manager. No Vault, lease engine or Kubernetes secret delivery is exercised.

## References

- [Evidence standards](../../research-methodology/evidence-standards.md)
