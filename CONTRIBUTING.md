# Contributing

Thanks for helping. Before opening a pull request:

1. Read [DEVELOPMENT.md](DEVELOPMENT.md) — especially the design rules
   (read-only checks, stable finding keys, no async runtime, strict config).
2. `scripts/build.sh` must pass (tests + amd64/arm64 build). Docker is the only requirement.
3. Test behaviour on a real Debian or Ubuntu host with `secpipe -c /dev/null run --dry-run`
   and mention the distro/version in the PR.
4. New or changed findings must be documented in [docs/CHECKS.md](docs/CHECKS.md)
   (severity, meaning, verify, fix, silence); new config keys in
   [docs/CONFIGURATION.md](docs/CONFIGURATION.md) and `config.example.toml`.
5. Add a line to [CHANGELOG.md](CHANGELOG.md).

By contributing, you agree that your contributions are licensed under the project license
(AGPL-3.0-only, see [LICENSE](LICENSE)).

False positives are bugs — please report them with the finding key, distro, and the
`secpipe check <name> --json` output (redact hostnames/IPs as needed).
