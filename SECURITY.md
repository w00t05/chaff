# Security policy

CHAFF is a defensive security tool. This document covers how to report a
vulnerability in CHAFF and how to run the project safely.

## Reporting a vulnerability

Please report security issues **privately**, not in public issues or pull
requests. Use the repository's **Security → Report a vulnerability** (private
advisory) to open a confidential report.

Include, as far as you can: the affected component (e.g. `guard`, `divert`,
`honeypot`, `tarpit`, `learn`, `defend`, `report`), a description, and steps to
reproduce. We aim to acknowledge a report within a few days and will coordinate
a fix and disclosure timeline with you. This is a pre-1.0 project maintained on a
best-effort basis — there are no formal SLAs yet.

Please do not test against systems you do not own or operate.

## Supported versions

CHAFF is pre-release (proof of concept). Only the latest `main` is supported.
Interfaces, policy format, and behavior may change without notice until a
tagged 1.0.

## Running CHAFF safely

CHAFF defends a web server by deception and containment. A few deployment rules
keep that safe:

- **Deploy only on infrastructure you own or operate.** The honeypot, tarpit,
  and diversion features deliberately mislead and slow down a client the
  defender has quarantined. Only point CHAFF at your own services.
- **The honeypot serves synthetic data only.** Do not place real customer
  records, real credentials, or production secrets anywhere the honeypot or
  tarpit can serve them. The shipped honeytokens are decoys; treat them as such.
- **Start in monitor mode.** Run with `mode: monitor` first and review the
  incident reports before switching to `mode: enforce`, so you understand what
  CHAFF would block and quarantine on your traffic.
- **The data guard is inline.** It proxies and inspects responses; see the
  README for its performance characteristics (response buffering, disabled
  origin compression on the inspected hop) before putting it in front of
  streaming endpoints or large downloads.

## Validate only in a sealed lab

Exercise CHAFF against an **intentionally vulnerable** application and a
synthetic dataset, never a real service or real data. Such a target must never
be exposed to a routable network — run it only on an isolated, disposable VM,
to be attacked in a sealed environment and nowhere else.
