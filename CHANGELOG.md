# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Planned

- Additional checks (Docker socket permissions, `auditd`, systemd unit hardening, more `sysctl` keys).
- Baseline comparison between two JSON reports.

## [0.1.0] - 2026-12-25

First public release.

### Added

- Read-only `vps-redoubt audit` command with 22 checks across 8 categories: SSH (`SSH-001`–`SSH-006`),
  accounts and sudo (`USER-001`, `USER-002`, `SUDO-001`, `AUTH-001`), host firewall (`FW-001`), automatic
  updates (`UPD-001`, `UPD-002`), file permissions (`FS-001`–`FS-004`), kernel hardening (`SYS-001`,
  `SYS-002`), network exposure (`NET-001`, `DOCKER-001`) and TLS certificates (`TLS-001`).
- Effective `sshd_config` loader that expands `Include` drop-ins in place and applies OpenSSH's
  first-value-wins rule, ignoring `Match` blocks.
- 0–100 score with A–F grade; skipped checks are excluded from scoring.
- Three report formats: plain text (colour when attached to a terminal), Markdown and JSON.
- `--fail-under N` exit-code gate for scripts, `-o FILE` report output, `--tls HOST[:PORT]` optional
  certificate expiry checks and `--root DIR` for auditing a prepared root tree.
- `vps-redoubt checks` command listing every check with its severity and category.
- Zero runtime dependencies: Python 3.9+ standard library only.
- Read-only test suite (122 tests) that runs against synthetic root trees on Linux, macOS and Windows.
- GitHub Actions CI (Ubuntu, Windows, macOS), issue templates and Dependabot for actions updates.
- Documentation in English and Simplified Chinese, sample reports, security policy and contribution guide.

### Known limitations

- The tool reports; it does not modify or harden the host.
- Automatic update checks cover APT-based systems only.
- `Match` blocks in `sshd_config` and IPv6 literal TLS targets are not evaluated.
