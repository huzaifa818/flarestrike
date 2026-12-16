# Changelog

## Unreleased

- Fixed Masscan-to-Nmap fingerprinting returning 0 services: Nmap now uses
  a TCP connect scan (`-sT`) for Masscan-discovered ports, the invalid
  Masscan `--output-flush` flag was removed, and `ssl/http` services are
  recognised as HTTPS web targets.

- Replaced `--out-dir` with `-o/--output filename.pdf`: the scan report is
  saved as a PDF at the exact requested path. Without `-o`, no report file
  is written and results stay in the terminal.

## 1.1.0 - 2026-12-16

- Short `-t` flag for `--target`; scope confirmation is now a simple `y`/`Y`.
- Self-update: `--update` (or `update`), with local-change backup.
- masscan is optional: missing/failing masscan falls back to an Nmap connect
  scan (all ports for one host, top 1000 for CIDR, stated in the report).
- nuclei, searchsploit and msfconsole are optional stages; a missing tool
  skips only its stage and the report records that it did not run.
- Fixes: per-host fingerprinting with only that host's ports, RC files point
  at the specific host (never a whole network), exploit queries are cached
  and dash-led terms dropped, Rich markup in titles no longer crashes the
  operator gate, timeouts kill the whole process group, and a scan with no
  open services still writes a report.
- Test suite expanded to 38 offline tests.

## 1.0.0 - 2026-12-16

- Initial professional release set: scoped IPv4/CIDR fingerprinting pipeline.
- Fail-closed scope enforcement with typed authorization confirmation.
- Masscan/Nmap fingerprinting, Nuclei high/critical detection, searchsploit and Metasploit module matching.
- Operator gate before review-only RC file generation; exploits are never executed.
- Timestamped JSON reports with evidence records.
- Offline unit test suite and GitHub Actions CI for Python 3.10-3.13.
