# Bounty Scout

Bounty Scout is a Python CLI for authorized bug bounty reconnaissance and non-destructive web security checks. It is designed for Linux-first workflows, scope-aware target handling, and request-per-second controls.

This project is intentionally built with guardrails:

- Network actions require `--i-have-authorization`.
- Scans require a scope file.
- Checks are non-destructive by default.
- Rate limiting is global across HTTP requests.
- Findings are evidence-based and suitable for triage notes.

## What It Does

- Enumerates candidate subdomains from a wordlist.
- Resolves discovered hostnames with DNS.
- Probes HTTP and HTTPS targets.
- Runs safe checks for:
  - Missing security headers.
  - Risky CORS behavior.
  - Potentially risky HTTP methods.
  - TLS certificate metadata.
  - `/.well-known/security.txt`.
- Exports JSON reports.

## What It Does Not Do

Bounty Scout does not ship exploit payloads, brute forcing, authentication attacks, denial-of-service logic, destructive writes, or automatic exploitation chains. Add new checks only when they are allowed by the target program rules and are safe for production systems.

## Install

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

The current version uses only the Python standard library.

## Quick Start

Create a scope file:

```text
example.com
*.example.com
https://www.example.com
```

Enumerate subdomains:

```bash
bounty-scout enumerate \
  --domain example.com \
  --scope config/example_scope.txt \
  --wordlist config/subdomains_small.txt \
  --out reports/subdomains.txt \
  --rps 2 \
  --i-have-authorization
```

Scan targets:

```bash
bounty-scout scan \
  --scope config/example_scope.txt \
  --targets reports/subdomains.txt \
  --out reports/findings.json \
  --rps 2 \
  --i-have-authorization
```

Run enumeration and scanning together:

```bash
bounty-scout run \
  --domain example.com \
  --scope config/example_scope.txt \
  --wordlist config/subdomains_small.txt \
  --out reports/findings.json \
  --rps 2 \
  --i-have-authorization
```

## Scope Rules

Each line in the scope file can be:

- A domain, such as `example.com`.
- A wildcard domain, such as `*.example.com`.
- A full URL, such as `https://app.example.com`.

Blank lines and lines starting with `#` are ignored.

## Checks

Run all checks:

```bash
bounty-scout scan --scope scope.txt --targets targets.txt --out findings.json --i-have-authorization
```

Run selected checks:

```bash
bounty-scout scan \
  --scope scope.txt \
  --targets targets.txt \
  --checks headers,cors,methods,tls,securitytxt \
  --out findings.json \
  --i-have-authorization
```

## Rate Limiting

Use `--rps` to control requests per second:

```bash
bounty-scout scan --scope scope.txt --targets targets.txt --rps 1 --i-have-authorization
```

Use low values unless the bug bounty program explicitly permits higher traffic.

## Development

Run tests:

```bash
python -m unittest discover -s tests
```

Project layout:

```text
bounty_scout/
  cli.py
  http_client.py
  models.py
  rate_limit.py
  reporting.py
  scope.py
  enumerators/
  scanners/
config/
tests/
```

## Responsible Use

Use this only on assets you own or have explicit written permission to test. Always read the program policy before scanning, obey exclusions, keep request rates modest, and stop immediately if a service behaves unexpectedly.
