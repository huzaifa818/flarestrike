# FlareStrike

[![Tests](https://github.com/huzaifa818/flarestrike/actions/workflows/tests.yml/badge.svg)](https://github.com/huzaifa818/flarestrike/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

FlareStrike is an operator-controlled IPv4 assessment pipeline for authorized targets. It performs port discovery, service fingerprinting, high/critical Nuclei checks, public exploit-reference matching, manual candidate selection, and optional PDF reporting.

**FlareStrike does not execute exploits.** Metasploit resource files are generated for manual inspection only. The tool does not capture a live session or prove exploitability automatically.

## Features

- Fail-closed scope: `--confirm-scope` plus a typed `y` confirmation, IPv4/CIDR only, 1,024-address cap
- Masscan port discovery and Nmap service/version fingerprinting
- **Live terminal output:** FlareStrike banner, phase headings, command output, elapsed-time indicators, and a final scan summary
- **Nmap progress:** interactive output and periodic scan statistics are shown while Nmap is running
- **Nmap fallback:** if masscan is missing, lacks raw-packet privileges, or fails, discovery automatically falls back to an Nmap connect scan
- Optional stages degrade gracefully: missing nuclei/searchsploit/msfconsole skips only that stage, and the report records that it did not run
- Nuclei high/critical checks with intrusive tags excluded; generic TLS-only services are not mistaken for HTTP
- Public exploit-reference matching (searchsploit + Metasploit module lookup), each unique service searched once
- Operator gate: you select candidates, RC files are review-only and point at the specific host
- Optional PDF report with `-o filename.pdf`, including per-stage status and evidence records
- Self-update: `--update`

## Pipeline

`Scope confirm (y) -> Masscan (or Nmap fallback) -> Nmap -sV -> Nuclei -> Exploit match -> Operator gate -> RC review file -> PDF report (with -o)`

## Requirements

- Python 3.10 or newer
- Kali Linux, NetHunter, or another Linux distribution
- **Required:** nmap
- **Recommended (optional):** masscan, nuclei, searchsploit (exploitdb), msfconsole

Install on Kali / NetHunter:

    sudo apt update
    sudo apt install nmap masscan nuclei exploitdb metasploit-framework

Only nmap is required to run. Without masscan, FlareStrike uses an Nmap connect scan: all TCP ports for a single host, top 1000 ports per host for a CIDR (the report states which coverage was used). Masscan needs raw-packet privileges; FlareStrike checks for root or CAP_NET_RAW first and skips directly to Nmap when those privileges are unavailable.

Install Python dependencies:

    python3 -m venv .venv
    source .venv/bin/activate
    python -m pip install --upgrade pip
    python -m pip install -r requirements.txt

## Run

    python3 flarestrike.py --version
    python3 flarestrike.py -t 192.0.2.10 --confirm-scope
    python3 flarestrike.py -t 192.0.2.10 --confirm-scope -o report.pdf

A bounded IPv4 CIDR is also accepted, up to 1,024 addresses:

    python3 flarestrike.py -t 192.0.2.0/28 --confirm-scope

`--target` works too; `-t` is the short form. After `--confirm-scope`, the program shows the exact target and asks you to type `y` (or `Y`) to confirm you have written authorization. Anything else aborts. Hostnames and IPv6 targets are rejected. Large networks are rejected rather than partially added to scope.

## Terminal output

The banner and scan summary are printed automatically when you run FlareStrike. Masscan open-port records are streamed as they are flushed. Nmap uses its human-readable interactive output and prints periodic timing statistics every 10 seconds. Nuclei and SearchSploit keep their machine-readable JSON out of the terminal; a live elapsed-time spinner is shown, followed by a readable result summary.

You do not need a second command to view progress or the final report path. Press `Ctrl+C` to stop an active scan; FlareStrike handles the interrupt and exits without claiming the scan completed.

## Update

    python3 flarestrike.py --update

(`python3 flarestrike.py update` also works.) In a git checkout, local changes are stashed first as a recoverable backup, then the latest main branch is pulled. In a plain ZIP folder, the latest archive is downloaded from GitHub and differing files are backed up before being replaced. Your `outputs/` and virtual environments are never touched.

## Output

Use `-o filename.pdf` to save the scan report as a PDF with exactly that filename:

    python3 flarestrike.py -t 192.0.2.10 --confirm-scope -o report.pdf

A path works too, for example `-o reports/client-scan.pdf`; the parent folder is created automatically. The filename must end in `.pdf`. Without `-o`, results are shown in the terminal and no PDF report is saved. A completed scan with no open services still writes the requested PDF. Each report records per-stage status, so a skipped stage (for example nuclei not installed) is never mistaken for a check that ran and found nothing. Review-only RC files and evidence placeholders are written beside the requested PDF; without `-o`, they remain in `outputs/`. Evidence JSON files are placeholders containing the generated RC text; they do not contain session proof unless an operator adds approved evidence manually.

## Safety and scan behavior

- Every discovered host is checked against the confirmed network before Nmap or Nuclei processing. Nuclei records outside scope are dropped, never reported.
- Masscan results are limited to TCP ports; Nmap uses service/version detection (-sV) without default NSE scripts. Each host is fingerprinted with only its own discovered ports.
- Nuclei is limited to critical/high severity, excludes common intrusive/DoS/fuzz tags, disables Interactsh, and uses a conservative rate limit.
- Exploit matching is search-only. Target-derived query text is sanitized before it is passed to searchsploit or the Metasploit console parser.
- Generated RC files contain show options and check, not an exploit command, and RHOSTS is set to the specific host the candidate was found on, never a whole network. Inspect all options and confirm authorization before any manual use.

Only test systems for which you have explicit written permission. Follow the authorization's target, time, and technique restrictions.

## Tests

Run the offline unit tests (no scanning tools or network access required):

    python -m unittest discover -s tests -v

## License

MIT. See [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).
