# FlareStrike

[![Tests](https://github.com/huzaifa818/flarestrike/actions/workflows/tests.yml/badge.svg)](https://github.com/huzaifa818/flarestrike/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

FlareStrike is an operator-controlled IPv4 assessment pipeline for authorized targets. It performs port discovery, service fingerprinting, high/critical Nuclei checks, public exploit-reference matching, manual candidate selection, and JSON reporting.

**FlareStrike does not execute exploits.** Metasploit resource files are generated for manual inspection only. The tool does not capture a live session or prove exploitability automatically.

## Features

- Fail-closed scope: typed authorization, IPv4/CIDR only, 1,024-address cap
- Masscan port discovery and Nmap service/version fingerprinting
- Nuclei high/critical checks with intrusive tags excluded
- Public exploit-reference matching (searchsploit + Metasploit module lookup)
- Operator gate: you select candidates, RC files are review-only
- Timestamped JSON reports with evidence records

## Pipeline

`Scope confirm -> Masscan -> Nmap -sV -> Nuclei -> Exploit match -> Operator gate -> RC review file -> JSON report`

## Requirements

- Python 3.10 or newer
- Kali Linux or another Linux distribution
- masscan, nmap, nuclei, and searchsploit
- Optional: msfconsole for Metasploit module-name lookup

Install Python dependencies:

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt

Install external tools with your distribution's package manager and follow each project's official installation instructions. masscan may require elevated privileges to send raw packets.

## Run

    python3 flarestrike.py --version
    python3 flarestrike.py --target 192.0.2.10 --confirm-scope

A bounded IPv4 CIDR is also accepted, up to 1,024 addresses:

    python3 flarestrike.py --target 192.0.2.0/28 --confirm-scope

The program asks for the exact authorization confirmation phrase before starting. Hostnames and IPv6 targets are rejected. Large networks are rejected rather than partially added to scope.

## Output

By default, artifacts are written to outputs/. Use --out-dir PATH to select another directory. Reports use timestamped names so repeated runs do not silently overwrite older reports. Evidence JSON files are placeholders containing the generated RC text; they do not contain session proof unless an operator adds approved evidence manually.

## Safety and scan behavior

- Every discovered host is checked against the confirmed network before Nmap or Nuclei processing.
- Masscan results are limited to TCP ports; Nmap uses service/version detection (-sV) without default NSE scripts.
- Nuclei is limited to critical/high severity, excludes common intrusive/DoS/fuzz tags, disables Interactsh, and uses a conservative rate limit.
- Exploit matching is search-only. Target-derived query text is sanitized before it is passed to the Metasploit console parser.
- Generated RC files contain show options and check, not an exploit command. Inspect all options and confirm authorization before any manual use.

Only test systems for which you have explicit written permission. Follow the authorization's target, time, and technique restrictions.

## Tests

Run the offline unit tests (no scanning tools or network access required):

    python -m unittest discover -s tests -v

## License

MIT. See [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).
