# Security policy

secpipe runs as root on servers, so security bugs in it matter. Thank you for reporting
them responsibly.

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub:
[*Security → Report a vulnerability*](https://github.com/mhxnahid/secpipe-agent/security/advisories/new) (private security advisory).

Include the version (`secpipe --version`), distro, and steps to reproduce. You'll get an
acknowledgement, and a fix or mitigation plan is coordinated with you before disclosure.

## Scope

In scope: anything in this repository — the agent, its packaging (`.deb`, systemd units,
maintainer scripts) and `secpipe setup` changes it makes to hosts. Examples: privilege
escalation via files the agent reads or writes, command injection through process names
or config, secrets (DSN, S3 keys) leaked to logs or reports, TLS verification bypass.

Out of scope: false negatives in detection heuristics (please open a normal issue with
details instead), and vulnerabilities in GlitchTip/Sentry or S3 servers themselves.

## Supported versions

Only the latest release receives fixes.
