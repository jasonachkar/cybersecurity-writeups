# Cybersecurity Writeups

Security research, runnable labs and small tools by Jason Achkar Diab, covering cloud security, application security, AI security, Linux security, DevSecOps and threat intelligence.

Read it at [docs.jasonachkardiab.com](https://docs.jasonachkardiab.com), or browse the Markdown here.

[Documentation](https://docs.jasonachkardiab.com) · [Project board](https://github.com/users/jasonachkar/projects/8) · [Roadmap](ROADMAP.md) · [Issues](https://github.com/jasonachkar/cybersecurity-writeups/issues) · [Releases](https://github.com/jasonachkar/cybersecurity-writeups/releases) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Start here

Every item below is runnable on a laptop or a disposable VM. Each page says what was executed, what was only read from a
source, what is a policy model, and what was **not tested**; results that surprised me are kept in the write-ups.

1. [Docker image and runtime hardening lab](labs/docker-security/README.md): an insecure and a hardened container measured from inside the container, a seccomp profile derived from `strace`, scanning, SBOM and local signing.
2. [Kubernetes lab](labs/kubernetes-security/README.md): a live local cluster: workload identity, RBAC, admission and network reachability before and after, with four policy engines compared on one 16-case corpus.
3. [Host telemetry detection lab](linux-security/host-telemetry-detection-lab.md): nine Linux detection rules as plain SQL, scored on labeled **synthetic** data, with the false positives and misses written down and a real-kernel `strace` cross-check.
4. [MCP tool-authorization lab](ai-security/mcp-tool-authorization-lab.md): a policy gateway that holds against a stand-in agent that obeys every injected instruction.
5. [Vulnerability research](vulnerability-research/index.md): three paired vulnerable/remediated studies on owned, isolated targets (tool SSRF, multi-tenant BOLA, CI/CD identity).
6. [Evidence standards](research-methodology/evidence-standards.md): the T0–T4 rubric every page is held to.
7. [Lab reproducibility audit](research-methodology/lab-audit.md): what each lab validates and what it does not.

## What was validated

| Domain | Artifact | What I built | How it was validated | Security outcome | Link |
| --- | --- | --- | --- | --- | --- |
| Docker | Insecure vs hardened container stacks | One Go service in two configurations; a static Dockerfile/Compose gate; a seccomp profile derived from `strace` of the shipped binary; scan, SBOM and local cosign scripts | 38 static tests (in CI). One recorded run on a disposable Docker host: 85 of 85 runtime assertions, including a seccomp on/off/default control that attributes a denial to the filter | Insecure: root, 40 capabilities, no filter, Docker socket answering, host directory writable. Hardened: uid 65532, no capabilities, read-only root, 128 MiB / 64-PID limits enforced (OOM-killed at 512 MiB; 13 of 200 children started). Scan counts did **not** rank the images (0 vs 4 findings), so attack surface is measured directly (86 vs 10 executables) | [Docker lab](labs/docker-security/README.md) |
| Kubernetes | Baseline vs hardened workload on a live kind cluster | RBAC, Pod Security Admission, a CEL admission policy, default-deny NetworkPolicy (with an enforcement smoke test), a 16-case corpus run through PSA, VAP, Kyverno CLI and OPA | One fresh-cluster run: 83 of 83 assertions. Plus 16 manifest tests and 12 Rego tests; 23 Kyverno CLI tests; 45 manifests schema-valid | The over-granted identity could list `kube-system` secrets; the hardened one reads exactly one ConfigMap (403 elsewhere). The hardened pod reaches only its data tier. Found a false positive and a gap in my own existing Kyverno policy | [Kubernetes lab](labs/kubernetes-security/README.md) |
| Linux | Host telemetry detection | Nine SQL rules with identity-aware process ancestry, exceptions that need an owner and an expiry, deduplication, and a "blind" state for missing telemetry | 23 tests over 855 synthetic events in 42 labeled scenarios, with the confusion matrix pinned; a real `strace` capture from a throwaway container: 5 of 5 designed analogs alert, the negative control stays silent | 7 documented residual false positives and 2 documented misses; background noise raised 0 alerts; a missing sensor or field is reported blind, never clean. Synthetic data, author-written: a regression guard, not a field accuracy estimate | [Detection article](linux-security/host-telemetry-detection-lab.md) |
| AI / MCP | Tool-authorization gateway | A mock MCP-style stdio server and a gateway: allowlist with pinned descriptors, user-AND-agent scopes, session taint, single-use bound approvals, output validation, hash-chained audit | 35 mechanism tests against a real child process; 16 scenarios, 31 proposed calls, expectations declared before each step; side effects watched on an independent channel | 11 allowed, 5 gated for a human, 15 denied; the only side effects were the three in-policy or approved executions. No language model is involved: the agent is a deterministic stand-in | [MCP article](ai-security/mcp-tool-authorization-lab.md) |
| AppSec / AI | Paired studies on owned targets | Tool-SSRF, multi-tenant BOLA and CI/CD-identity experiments with vulnerable and remediated paths | Paired HTTP cases with seeded state; policy and container-path tests (tiers per study) | Same cases against both paths, with denial state checked; no cloud execution | [Vulnerability research](vulnerability-research/index.md) |
| DevSecOps | Supply chain and pipeline boundaries | Offline policy decisions for digest, provenance identity, source, builder and SBOM; untrusted-workflow and fail-closed scanner fixtures | Local positive and negative fixtures (see each lab's own status) | Unsigned, wrong-identity and changed-bytes cases rejected in the model; no real signing service | [Supply-chain lab](labs/supply-chain/README.md), [Secure CI/CD lab](labs/secure-cicd/README.md) |

Evidence labels used throughout: `tested locally` (executed, output kept), `source-reviewed` (read in a primary source, not executed),
`policy model` (a rule evaluated by a test, not enforced by the real system), and `requires-review` (no independent reviewer yet — every new
page carries it). "Tested locally" is not "proven in production"; each page lists what it did not test.

## Active deep dives

These four are the current focus. Each links to its lab and names the next experiment, because the open items are the honest part.

- **Docker security** — [lab](labs/docker-security/README.md). Next: AppArmor and rootless/user-namespace runs on a host that supports them, cgroup v2, and a CI job once the privileged lab has been tried on a hosted runner.
- **Kubernetes security** — [lab](labs/kubernetes-security/README.md). Next: Kyverno and Gatekeeper as live admission controllers, signed-image admission against a real signature, API-server audit logging, and binding the "approved" token label to something the pod author cannot set.
- **Linux security** — [article](linux-security/host-telemetry-detection-lab.md), [lab](labs/linux-host-telemetry/README.md). Next: a production sensor (auditd or eBPF) feeding the same rules, and the enrichment fields (parsed `ExecStart`, writer session, package ownership) that would remove the residual false positives without allowlisting tools.
- **AI/MCP security** — [article](ai-security/mcp-tool-authorization-lab.md), [lab](labs/mcp-tool-authorization/README.md). Next: a run against a real model, per-argument provenance in place of session-level taint, and anchoring the audit log's head hash.

## Repository layout

| Path | Contents |
| --- | --- |
| `cloud-security/`, `appsec/`, `ai-security/`, `linux-security/`, `devsecops/`, `threat-intel/` | Research articles |
| `labs/` | Runnable experiments with expected-success and expected-failure cases |
| `vulnerability-research/` | Paired vulnerable and remediated studies on owned targets |
| `research-methodology/` | Evidence standards, research index and open questions |
| `docs/` | Tutorials, certification study notes and authoring guides |
| `site-pages/` | Pages that exist only on the website, and the script catalog |
| `docs-site/` | The website, built with Astro Starlight |

## Working on it

Node 24 or later is required.

```sh
npm ci --ignore-scripts
npm run validate          # content, metadata, links and lab tests
npm --prefix docs-site ci --ignore-scripts
npm run docs:serve        # local website with the current content
npm run verify:docs       # build and browser tests
```

Changes reach `main` through a reviewed pull request. CI builds the site from the Markdown sources, tests it, and publishes that exact artifact to `gh-pages`. Nothing on `gh-pages` is edited by hand. See the [deployment review](publishing/deployment-review.md).

## Scope

The content is for education and defense. "Tested locally" does not mean proven in production; each page lists what it did not test.

<!-- AUTOGENERATED_INDEX_START -->
## Index

_This section is autogenerated. Do not edit entries here directly; update each writeup’s front matter instead._

### Cloud Security

- [AWS IAM at Scale: Federation, Delegation, and Guardrails](cloud-security/iam-at-scale.md) (2026-07-25)
- [AWS Multi-Account Landing Zones: Guardrails and Control-Plane Isolation](cloud-security/multi-account-landing-zones.md) (2026-07-25)
- [Cloud Detection Engineering: Durable Telemetry, High-Signal Analytics and Safe Response](cloud-security/cloud-detection-and-response.md) (2026-07-25)
- [Cloud Network Segmentation and Egress Control: Routing, Private Endpoints and Failure Domains](cloud-security/cloud-network-segmentation.md) (2026-07-25)
- [Cloud Security overview](cloud-security/index.md) (2026-07-25 · 2 min)
- [Kubernetes Multi-tenancy: Boundaries, Isolation, and Operations](cloud-security/kubernetes-multi-tenancy.md) (2026-07-25)
- [Serverless Security Engineering: Event Trust, Function Identity and Runtime Reuse](cloud-security/serverless-security.md) (2026-07-25)

### Application Security

- [API and Microservice Trust Boundaries: Workload Identity, User Context and Downstream Authorization](appsec/api-microservices-threat-modeling.md) (2026-07-25)
- [Application Security overview](appsec/index.md) (2026-07-25 · 2 min)
- [Engineering Tenant Isolation for a Multi-tenant SaaS Platform](appsec/saas-multitenancy-isolation.md) (2026-07-25)
- [Layered Runtime Application Protection: WAF, In-Process Controls and eBPF Enforcement](appsec/runtime-protection-rasp-waf.md) (2026-07-25)
- [OAuth 2.0 and OpenID Connect Security Engineering](appsec/oauth2-oidc-deep-dive.md) (2026-07-25)
- [Threat-Driven Security Architecture for AI Agents](appsec/ai-agent-security.md) (2026-07-23)

### DevSecOps

- [Evidence-Preserving Security Scanning and Release Gates](devsecops/evidence-preserving-security-pipelines.md) (2026-10-22)
- [DevSecOps overview](devsecops/index.md) (2026-07-25 · 2 min)
- [Infrastructure as Code Security and Policy Engineering](devsecops/iac-security-and-policy-as-code.md) (2026-07-25)
- [Secrets Management Engineering: Identity, Delivery, Rotation and Runtime Exposure](devsecops/secrets-management.md) (2026-07-25)
- [Secure CI/CD Pipeline Architecture and Trust Boundaries](devsecops/secure-cicd-pipeline-design.md) (2026-07-25)
- [SecureObs: Customer-side CI Security Scanning with a Multi-tenant Findings Platform](devsecops/secureobs-multitenant-security-scanner.md) (2026-07-25)
- [Software Supply-chain Evidence: SBOMs, Provenance, Signing, and Verification](devsecops/supply-chain-sbom-signing.md) (2026-07-25)

### AI Security

- [MCP Tool Authorization Lab: A Gateway That Holds When the Model Does Not](ai-security/mcp-tool-authorization-lab.md) (2026-11-05)
- [AI Security overview](ai-security/index.md) (2026-10-22 · 1 min)
- [Evidence-Driven AI Agent and MCP Security](ai-security/evidence-driven-agent-security.md) (2026-10-22)

### Linux Security

- [Host Telemetry Detection Lab: Nine Linux Rules, Their False Positives, and What They Cannot See](linux-security/host-telemetry-detection-lab.md) (2026-11-05)
- [Linux Host Analysis Without Invented Attack Paths](linux-security/evidence-driven-host-analysis.md) (2026-10-22)
- [Linux Security overview](linux-security/index.md) (2026-10-22 · 1 min)

### Threat Intelligence

- [Attack Path Analysis: Preconditions, Reachability and Evidence-Backed Control Breaks](threat-intel/attack-path-analysis.md) (2026-07-25)
- [Cloud Incident Case Studies: Evidence, Chronology, and Control Lessons](threat-intel/cloud-breach-case-studies.md) (2026-07-25)
- [Threat Intelligence overview](threat-intel/index.md) (2026-07-25 · 2 min)

### Tutorials

- [Azure Landing Zone Security Engineering Guide](docs/tutorials/azure-landing-zone/README.md) (2026-07-21 · 35 min)
- [Configuring Azure Firewall with UDR-Based Traffic Control](docs/tutorials/azure-firewall-walkthrough/README.md) (Security, Azure · 2026-06 · 8 min)
- [Detection Engineering with Microsoft Sentinel](docs/tutorials/detection-engineering-sentinel/README.md) (Security, Sentinel · 2026-06 · 17 min)
- [OWASP API Security Top 10 (2023)](docs/tutorials/owasp-api-security-top-10/README.md) (Security, OWASP · 2026-06 · 28 min)
- [Implementing Security Gates in CI/CD Pipelines](docs/tutorials/ci-cd-gates/README.md) (DevSecOps, CI/CD, SAST, SCA (+4) · 2024-06 · 25 min)
- [Securing Azure Entra ID: A Zero Trust Approach](docs/tutorials/securing-entra-id/README.md) (Azure, Entra ID, IAM, Zero Trust (+3) · 2024-05 · 25 min)

### Research

- [Advanced Cloud Security Engineering: IAM, DevSecOps, Architecture & Detection](docs/research/enterprise-cloud-security-engineering/README.md) (Cloud Security, IAM, DevSecOps, Detection Engineering (+4) · 2026-06 · 55 min)
- [Common OAuth 2.0 Misconfigurations and Exploits](docs/research/oauth-misconfigurations/README.md) (Security, OAuth · 2026-06 · 13 min)
- [Threat Modeling for Multi-Tenant SaaS Applications](docs/research/threat-modeling-saas/README.md) (Security, SaaS · 2026-06 · 22 min)

### Certification Notes

- [CompTIA Security+ SY0-701 study notes](docs/certification-notes/security-plus/README.md) (2026-07-25 · 4 min)
- [Microsoft SC-500 study notes](docs/certification-notes/sc-500/README.md) (2026-07-25 · 6 min)
- [Google Cybersecurity Certificate Study Guide](docs/certification-notes/google-cybersecurity/README.md) (Linux, SQL, Python, SIEM (+1) · 2026-06 · 20 min)
- [Microsoft AZ-900: Azure Fundamentals Study Guide](docs/certification-notes/az-900/README.md) (Azure, Cloud Security, Fundamentals · 2026-06 · 15 min)
<!-- AUTOGENERATED_INDEX_END -->
