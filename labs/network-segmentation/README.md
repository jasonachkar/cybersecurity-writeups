---
id: network-segmentation
title: Segmentation and egress lab on real routing
navTitle: Network segmentation
domain: cloud-security
order: 98
summary: Routes and filters real packets between Linux network namespaces to test allowed, denied, IPv6 and asymmetric paths.
implementationStatus: tested
related:
  research: [cloud-network-segmentation]
sourceFiles:
  - { path: labs/network-segmentation/lab.py, label: Topology and checks, language: python, primary: true }
  - { path: labs/network-segmentation/run.sh, label: Runner, language: bash }
runCommands: ['bash labs/network-segmentation/run.sh']
---

# Segmentation and egress lab on real routing

Routes and filters real packets between Linux network namespaces to test allowed, denied, IPv6 and asymmetric paths.

## Run it

From the repository root:

```sh
bash labs/network-segmentation/run.sh
```

A failing check exits non-zero. No cloud resource or real credential is used.

## What it shows

- Separate subnets alone isolate nothing.
- A routable destination can reject the caller, and an accepted identity is useless without a route.
- A stateful rule allows one intent and its replies; a stateless rule needs an explicit return rule.
- An IPv4 policy leaves IPv6 open until it has its own policy.
- Filtering a name does not stop a client that has the address.
- Replies returning through a second stateful filter are dropped.

## What it does not show

Linux namespaces and iptables stand in for cloud routing. This is not evidence about VPCs, Transit Gateway, security groups or any provider firewall. The name filter is a stand-in function, not a DNS server.

## References

- [Evidence standards](../../research-methodology/evidence-standards.md)
