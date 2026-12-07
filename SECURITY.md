# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub Security Advisories:
[open a private report](https://github.com/Saivignesh-1177/detection-engineering-lab/security/advisories/new)
(Security tab, then "Report a vulnerability"). Do not open a public issue for a suspected vulnerability.

A useful report has the commit or release you tested, the steps or input file that reproduce the problem,
and what you observed.

## Scope

This repository is a detection-as-code lab with ATT&CK-mapped rules. It is a portfolio project, not a hosted service.

In scope:

- The engine in `detlab/`: crafted log input that crashes it or makes it hang.
- A rule that misses the behaviour it claims to detect, with a sample event that shows it.

Out of scope:

- The simulated intrusion data in `data/` is synthetic and contains no real hosts or accounts.

## What to expect

- An acknowledgement within 5 business days.
- A first assessment within 14 days, with a severity and a plan.
- A fix, or a written decision to accept the risk, published as a GitHub Security Advisory. You are credited
  unless you ask not to be.

Only the `main` branch and the latest release are supported. There is no bug bounty.
