# Security Policy

FlareStrike is for authorized security testing only. Only run it against systems you own or have explicit written permission to test.

## Reporting a vulnerability

If you find a security issue in FlareStrike itself, please open a GitHub issue with a clear description and steps to reproduce. Do not include secrets, tokens, or data from real targets.

## Scope safety

- Scope confirmation is fail-closed: `--confirm-scope` plus the typed authorization phrase are required.
- Hostnames and IPv6 targets are rejected; CIDR targets are capped at 1,024 addresses.
- FlareStrike does not execute exploits. Generated Metasploit RC files are review-only.
