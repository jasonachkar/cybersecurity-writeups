---
title: "Evidence-Driven AI Agent and MCP Security"
id: "evidence-driven-agent-security"
navTitle: "Agent and MCP evidence"
order: 10
type: "ai-security"
summary: "Separate configuration, observed activity, authorization, and exploitability when assessing AI agents and their tools."
keyTakeaway: "Discovering an agent capability is evidence of configuration; proving its effective authority requires a separate, scoped check."
tags:
  - ai-security
  - mcp
  - agent-permissions
  - evidence
date: "2026-10-22"
lastReviewed: "2026-11-02"
reviewStatus: "requires-review"
validatedAgainst:
  - "2026-11-02 research-protocol and local-test audit; retained product claims require independent renewed source review"
  - "Source inspection of agent discovery, assessment, evidence, and telemetry implementation"
sourceQuality: "requires-review"
implementationStatus: "partially-tested"
reviewIntervalDays: 90
related:
  research:
    - ai-agent-security
---

# Evidence-Driven AI Agent and MCP Security

An agent security assessment should explain what an agent can reach, which authority
it receives, and what evidence supports each conclusion. Counting discovered tools
or drawing an impressive relationship graph does not answer those questions.

These findings synthesize source-level research into repository discovery, agent
settings, CI workflows, remote MCP assessment, and runtime metadata. They are
**engineering findings and recommendations**, not a claim of production compromise,
complete prompt-injection coverage, or tests reproduced in this article. The diagrams
are illustrative. See the [authorization lab](../labs/ai-agent-security/README.md)
for the separate, bounded controls exercised by this repository.

## Decision: keep evidence states separate

Configuration, effective permission, observed activity, and inference should remain
separate facts. A workflow granting write access is configured authority. A recorded
tool call is observed activity. Neither proves that an attack succeeded.

```mermaid
flowchart TD
  C[Repository configuration] --> P[Parse supported formats]
  P --> A[Assets and configured relationships]
  T[Allowlisted runtime metadata] --> O[Observed activity]
  A --> E[Evidence-aware assessment]
  O --> E
  E --> F[Finding with source and limitations]
  E --> U[Unsupported or unknown coverage]
```

Attach source revision, file location, rule version, evidence state, and limitations
to every finding. Preserve conflicting observations rather than silently overwriting
a configured edge with an observed edge. A static reference to an external endpoint
can establish a configured destination; it does not establish that traffic reached it.

For protocols, use the [MCP specification](https://modelcontextprotocol.io/specification)
as the primary reference and identify the exact revision during review. A tool
server's advertised interface does not establish that its implementation, operator,
or returned content is trustworthy.

## Findings from configuration and workflow analysis

The reviewed detection approach focuses on explicit, inspectable authority:

| Evidence | Security implication | Qualification |
| --- | --- | --- |
| Package launched without an exact version or image digest | Future launches may execute changed code | A pin does not prove artifact integrity or benign behavior |
| Literal credential in tool environment, headers, or arguments | Secret may be exposed through repository access or diagnostics | Detection and redaction can miss unknown formats |
| Non-loopback HTTP tool endpoint | Transport lacks TLS protection | A loopback exception is not a remote security boundary |
| Broad filesystem root or host mount | Tool can potentially reach unrelated material | Effective access still depends on identity and runtime policy |
| Privileged container, host namespace, or daemon socket | Tool execution may cross the intended isolation boundary | Container presence alone is insufficient isolation evidence |
| Unrestricted shell or disabled approval prompts | Untrusted planning can acquire broad execution authority | Restricting a prompt does not replace deterministic authorization |
| Comment-triggered CI agent with write permissions | Attacker-controlled text can reach a privileged automation path | Actor checks must cover the actual event and identity model |

Treat these as reviewable risk conditions. A configuration detector must not describe
an unexecuted prompt injection as a reproduced exploit. The [GitHub Actions security
reference](https://docs.github.com/en/actions/reference/security/secure-use) explains
why workflow permissions, untrusted inputs, and dependency pinning require explicit
review at the automation boundary.

## Bound active assessment independently

Passive discovery reads approved sources. Active probing sends requests to a system
and needs its own authorization. An authenticated dashboard session is insufficient
permission to probe every URL present in a repository.

```mermaid
flowchart TD
  R[Assessment request] --> M{Current membership and permission?}
  M -->|No| D[Deny]
  M -->|Yes| S{Approved target and bounded scope?}
  S -->|No| D
  S -->|Yes| B[Apply request, time, and response budgets]
  B --> P[Run authorized protocol probe]
  P --> E[Record response and uncertainty]
  B --> C[Propagate cancellation]
  C --> E
```

For a remote MCP authentication check, an unauthenticated protocol response is
bounded evidence about that endpoint and request. An accepted initialization does
not prove arbitrary tool execution, cross-tenant access, or authentication bypass on
every method. Redirect targets, DNS changes, internal address ranges, response sizes,
and cancellation need independent controls before enabling server-side requests.
This article does not claim those protections are fully implemented in the reviewed
code or verified against a live service.

> **Version check, 2026-12-29:** MCP `2026-07-28` [removed the `initialize` handshake](https://modelcontextprotocol.io/specification/2026-07-28/changelog), so "accepted initialization" above applies to earlier protocol revisions. The same limit holds for any single unauthenticated request: it shows how that request was answered, nothing more.

## Minimize evidence before it becomes durable

Redact credentials before storage, not just in the browser. Keep restricted evidence
behind its own read permission. A user who can see a finding title may not be entitled
to see the underlying document or transcript.

```mermaid
flowchart TD
  I[Untrusted source or event] --> V[Validate schema and size]
  V --> R[Redact secret-like values]
  R --> S[Store tenant-scoped evidence]
  S --> A{Evidence-read permission?}
  A -->|Yes| T[Render escaped content]
  A -->|No| M[Return metadata without content]
```

Runtime telemetry should use an explicit allowlist, bounded field lengths, and clear
retention policy. Model names, tool names, endpoints, and timestamps can still reveal
sensitive operational information even when prompt and response bodies are absent.
The [OpenTelemetry GenAI conventions](https://github.com/open-telemetry/semantic-conventions-genai)
are a vocabulary reference, not permission to collect every available attribute.

A new-destination signal is an inference for investigation. Legitimate rollout can
produce the same pattern, and missing telemetry can conceal actual activity. Keep
severity, evidence confidence, and coverage distinct in both exports and charts.

## Validation and limitations

A useful validation matrix includes malformed configuration, unknown launchers,
mutable action references, plaintext secrets, denied evidence access, cross-tenant
identifiers, cancelled jobs, missing telemetry, and active probes without scope.
Test successful and denied paths using synthetic inputs and authorized endpoints.

Source review establishes how a design is expressed; it does not reproduce a remote
assessment, validate an identity-provider deployment, or establish production safety.
Configuration formats evolve, secret redaction is incomplete, and absence of a
finding is meaningful only within the declared parser and rule coverage. Full source
review and protocol-version confirmation remain required before promoting this
article's review status.

## What was tested (2026-12-29)

The [ai-agent-security lab](../labs/ai-agent-security/README.md) passed on a local machine:

```sh
node --test labs/ai-agent-security/tests/broker.test.js
```

The run covers 14 authorization, approval and containment cases against a fake executor. **Not shown:** No model was run and no real tool was invoked.

These results cover only the behaviour listed. The rest of this article remains sourced explanation and engineering judgment.

## Research question and hypothesis

**Question:** Can an assessment keep configured capability, attempted activity and executed authority distinct?

**Falsifiable hypothesis (bounded experiment):** A proposed call rejected by the broker has no executor side effect and is recorded as a denial; any report that calls it execution overstates the evidence.

## Research threat model

| Element | Declared scope |
| --- | --- |
| Actor | Malicious tool output or actor controlling assessment input |
| Assets | Agent permissions, durable evidence and tenant-bound tool authority |
| Entry points | Repository settings, tool definitions, proposed calls and logs |
| Trust boundaries | Discovered configuration → verified context → authorization → execution evidence |
| Impact under investigation | Unsupported compromise claims, excessive tool authority or sensitive report retention |
| Trusted assumptions | Owned test host, reviewed fixture/code and independently established identity context; deployment administrators remain outside the local attacker model |

## Method and evidence requirements

Follow the [evidence standards](../research-methodology/evidence-standards.md).
The [related lab](../labs/ai-agent-security/README.md) owns setup, prerequisites, expected
output, safety, evidence collection and teardown. From repository root:

```sh
node --test labs/ai-agent-security/tests/broker.test.js
```

This command is a **tested local check**, with the scope below. Review test inputs
and failure assertions before interpreting a pass. For a deployment study, capture
exact versions/configuration, one allowed control, every intended denial, state
before/after and independent audit evidence. A policy file or syntax check is T1,
not enforcement proof. Do not deploy cloud resources from repository validation.

## Findings and interpretation

| Claim class | Evidence tier and boundary |
| --- | --- |
| Observed local result | T2/T3 within the linked harness: The broker test provides a local decision/execution distinction. The SSRF study supplies a separate URL-tool boundary and does not establish real model exploitability. |
| Architecture explanation in this article | T0: sourced explanation or engineering judgment under its stated assumptions |
| Configuration/schema examples | At most T1 unless a linked runtime test explicitly covers that example |
| Production effectiveness | Not established by this repository's local result |

## Practical guidance and failure containment

Preserve unknown states and source revisions rather than deriving exploitability from a graph edge. Apply minimization before durable storage, and scope active tests independently.

Count exercised allow/deny cases against the declared corpus, keeping structural,
native-policy and runtime results separate. Preserve failure, unknown and missing
telemetry states. Roll back the exact reviewed control change while retaining
evidence; broad privilege or global bypass is not an automatic recovery path.

## Limitations and what was not tested

The local experiment does not validate the complete reference architecture, live
cloud enforcement, hosted CI, production data, independent audit storage or
representative adversarial coverage. Retained implementation and historical
source-inspection descriptions are not newly reproduced results. Review status
remains `requires-review` until a reviewer rechecks the retained product claims
against `validatedAgainst` and the linked evidence.

Time to detect, time to contain, population false-positive/negative rates, pipeline
impact and monthly operational cost are **not measured in this article**. Use the
[measurement contract](../research-methodology/evidence-standards.md#measurement-contract)
to define clocks, denominators, repeated workloads and residual capabilities before
claiming those outcomes. Report local fixture counts separately from live coverage.

## Open questions

Can a real MCP/agent integration propagate bounded user purpose and correlate tool denials without retaining prompts or bearer tokens?

## References

- [MCP specification](https://modelcontextprotocol.io/specification)
- [GitHub Actions secure use reference](https://docs.github.com/en/actions/reference/security/secure-use)
- [OpenTelemetry GenAI semantic conventions](https://github.com/open-telemetry/semantic-conventions-genai)
- [Local AI-agent authorization lab](../labs/ai-agent-security/README.md)
