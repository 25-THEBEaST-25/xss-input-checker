# Security Policy

## Reporting a vulnerability

Please report security issues **privately** — do not open a public issue with exploit details.

- Preferred: GitHub's **"Report a vulnerability"** button under the **Security** tab (Private
  Vulnerability Reporting).
- Otherwise, open a minimal public issue requesting a private channel, with no exploit detail.

Include the affected version/commit, the issue and its impact, and reproduction steps.

## Important: what this tool is and is not

XSS Input Checker is a **detection aid**, not a sanitizer or a security boundary. A clean result
does **not** mean input is safe. Do not use it as your only XSS defence:

- Always escape output with a **context-aware encoder**, or use a strict allow-list sanitizer.
- Pattern matching has inherent false negatives (novel or heavily obfuscated payloads) and false
  positives (legitimate markup). Treat findings as a defence-in-depth signal.

Reports that it "missed a payload" are useful as **detection-coverage improvements**, not as
vulnerabilities in the usual sense — this library never claims to block anything.

## Scope

A small, dependency-free library/CLI. It has no network, filesystem-write, or privileged behaviour
beyond reading the input you hand it.
