# Security Policy

## Scope

**VespDex** is a local, read-only runtime telemetry analyzer written in Rust. It inspects previously recorded Sysmon EVTX/XML logs and v1 JSON captures to render timelines, process trees, and neutral behavior reports. **VespDex never launches samples or executes analyzed binaries.**

Security fixes target the active `main` branch and latest release candidate. No SLA or warranty is implied.

## Trust Boundaries

- **Untrusted Capture & EVTX/XML Inputs:** Parsing and XML entity decoding are bounded (file-size and event-count limits), but parsing untrusted captures is not a VM sandbox. Inspect files from untrusted sources using a non-privileged account.
- **No Malware Verdict:** VespDex reports observed event counts, process relationships, and missing collection coverage (`unattributed_event_count`, `processes_without_start`, `processes_with_unseen_parent`). It assigns zero risk scores or malware verdicts.
- **Sensitive Strings in Reports:** Recorded command lines, paths, domains, IP addresses, and hashes are preserved faithfully in exported JSON, CSV, JSONL, DOT, and Markdown outputs. Review reports before sharing externally.
- **Local PowerShell Sysmon Collection (`scripts/convert-sysmon.ps1`):** When reading from the local Sysmon channel on Windows, Sysmon must already be configured cleanly on the analysis host; outputs are bounded to the requested window.

## Reporting a Vulnerability

Please do **not** publish exploit details, malicious captures, credentials, or sensitive host logs in a public issue.

- Use GitHub **Private Vulnerability Reporting** from the repository's **Security** tab when available.
- If private reporting is unavailable, open a minimal public issue requesting a private contact channel without disclosing vulnerability details.

Include the affected VespDex version/commit, OS, reproduction steps using synthetic data, and observed vs. expected impact.
