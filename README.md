# vps-redoubt

**English** | [简体中文](README.zh-CN.md)

> A read-only security checkup for Linux VPS servers: 22 checks, a 0–100 score, and plain-language fixes.

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![Runtime dependencies: 0](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen.svg)](#design-principles)
[![Read-only by design](https://img.shields.io/badge/read--only-by%20design-informational.svg)](#design-principles)

A freshly rented VPS often starts with root SSH login enabled, password authentication on, no automatic
security updates, and no brute-force protection. Hardening scripts fix that — but running a script that
rewrites `sshd_config`, firewall rules and file permissions on a live server you are currently SSH'd
into is how people lock themselves out.

`vps-redoubt` takes the opposite approach: **it only looks**. It inspects the SSH configuration, accounts,
sudoers, firewall, update settings, file permissions, kernel parameters, listening services and (optionally)
TLS certificates, then gives you a score and one concrete fix per finding. It never edits system files,
never restarts services and has no telemetry.

```console
$ sudo vps-redoubt audit
vps-redoubt 0.1.0 - read-only security audit
Host: Ubuntu 24.04.1 LTS (Linux 6.8.0-51-generic) | root: /
Score: 70/100 (grade C)
Summary: 14 pass, 2 warn, 4 fail, 2 skip

SSH
  [FAIL] SSH-001  high      SSH root login is disabled
         PermitRootLogin is 'yes': root may log in over SSH with a password.
         Fix: Set `PermitRootLogin no` in /etc/ssh/sshd_config (or a drop-in under
              /etc/ssh/sshd_config.d/), run `sshd -t`, reload sshd, and keep a second
              sudo-capable session open until you confirm you can still log in.
  ...
```

A complete example report is in [`examples/sample-report.md`](examples/sample-report.md) (also as
[`sample-report.json`](examples/sample-report.json)). It is generated from a synthetic Ubuntu 24.04
fixture for illustration, not from a real server.

See the [Chinese README](README.zh-CN.md) for a Chinese walkthrough.

## What it checks

22 read-only checks across 8 categories:

| ID | Severity | What it verifies |
| --- | --- | --- |
| **SSH** | | Resolves the effective `sshd_config`, including `Include` drop-ins, with first-value-wins semantics |
| SSH-001 | high | Root SSH login is disabled (`PermitRootLogin no`) |
| SSH-002 | high | SSH password authentication is disabled |
| SSH-003 | high | Empty SSH passwords are rejected |
| SSH-004 | medium | `MaxAuthTries` is 4 or fewer |
| SSH-005 | low | X11 forwarding is disabled |
| SSH-006 | high | Public key authentication is enabled |
| **Accounts and sudo** | | Inspects `/etc/passwd`, `/etc/shadow`, sudoers and fail2ban |
| USER-001 | critical | No extra UID 0 accounts exist |
| USER-002 | critical | No account has an empty password field in `/etc/shadow` |
| SUDO-001 | high | No `NOPASSWD` rules in `/etc/sudoers` or `/etc/sudoers.d` |
| AUTH-001 | low | fail2ban is active (via systemd or `fail2ban-client`) |
| **Host firewall** | | Probes ufw, firewalld, nftables and iptables; static fallback only when no probe is available |
| FW-001 | high | A host firewall is active |
| **Automatic updates** | | Reads APT periodic settings and the reboot-required marker |
| UPD-001 | medium | Unattended security updates are enabled (APT-based systems) |
| UPD-002 | low | No system restart is pending |
| **File permissions** | | Checks credential files, SSH host keys and `authorized_keys` |
| FS-001 | critical | `/etc/shadow` is not world-readable or group/other-writable |
| FS-002 | critical | `/etc/passwd` and `/etc/group` are not group/other-writable |
| FS-003 | high | SSH host private keys are not accessible to group or others |
| FS-004 | high | `authorized_keys` files and their `.ssh` directories are not writable by group or others |
| **Kernel hardening** | | Runtime `sysctl` value, falling back to configuration files |
| SYS-001 | medium | TCP SYN cookies are enabled |
| SYS-002 | low | Address space layout randomisation is fully enabled |
| **Network exposure** | | Parses `ss -tulpn` and Docker daemon configuration |
| NET-001 | high | No high-risk service (Redis, MySQL, PostgreSQL, MongoDB, Docker API, Elasticsearch, Memcached, CouchDB, Consul, ZooKeeper) listens on a wildcard address |
| DOCKER-001 | high | Docker daemon is not exposed over plain TCP without TLS |
| **TLS certificates** | | Optional, only when `--tls HOST[:PORT]` is given |
| TLS-001 | medium | Certificates verify correctly and are valid for at least 15 days |

Run `vps-redoubt checks` at any time to print the authoritative list from the installed version.

## Quick start

Requirements: Python 3.9 or newer and a Linux host you want to inspect. Root (or `sudo`) is recommended:
reading `/etc/shadow` and querying `ufw`, `ss` and `iptables` needs privileges, otherwise those checks
are skipped rather than guessed.

The tool has **zero runtime dependencies** — only the Python standard library.

### Install from source (current release)

```bash
git clone https://github.com/TomoYoo1/vps-redoubt.git
cd vps-redoubt
python3 -m pip install --user .
```

Or with [pipx](https://pipx.pypa.io/), which keeps it in an isolated environment:

```bash
pipx install git+https://github.com/TomoYoo1/vps-redoubt.git
```

No installation needed at all — run it straight from the checkout:

```bash
PYTHONPATH=src python3 -m vps_redoubt audit
```

### Run an audit

```bash
sudo vps-redoubt audit
```

If `sudo` cannot find the command (because it was installed under `~/.local/bin` and sudo's
`secure_path` does not include that directory), use one of:

```bash
sudo env PATH="$PATH" vps-redoubt audit
sudo python3 -m vps_redoubt audit   # from the source checkout
```

Then review the findings and apply the suggested fixes yourself, in the order you are comfortable with.
Keep a second SSH session open while changing SSH or firewall settings.

### Options

| Command | Description |
| --- | --- |
| `vps-redoubt audit` | Audit the local host. Read-only. |
| `vps-redoubt audit --format text\|markdown\|json` | Output format (default: `text`). |
| `vps-redoubt audit -o report.md` | Write the report to a file instead of stdout. |
| `vps-redoubt audit --tls example.com` | Also check the TLS certificate of `example.com:443` (repeatable, supports `host:port`). |
| `vps-redoubt audit --fail-under 80` | Exit with status 1 when the score is below 80 (useful in CI/cron). |
| `vps-redoubt audit --root /mnt/snapshot` | Audit a prepared root tree instead of `/` (used by the tests; runtime probes are skipped unless live). |
| `vps-redoubt audit --no-color` | Disable ANSI colours. |
| `vps-redoubt checks` | List every check with its ID, severity and category. |
| `vps-redoubt --version` | Print the version. |

Exit codes for `audit`: `0` audit completed (and met `--fail-under` if given), `1` the score is below
`--fail-under` or no checks could be evaluated while a threshold was requested, `2` the report file could
not be written or the arguments were invalid.

### Examples

```bash
# Human-readable checkup on the server
sudo vps-redoubt audit

# Save a Markdown report you can paste into an issue or ticket
sudo vps-redoubt audit --format markdown -o vps-report.md

# JSON for dashboards or cron jobs; fail when the score drops below 80
sudo vps-redoubt audit --format json -o /var/lib/vps-report.json --fail-under 80

# Also verify certificate expiry for two hostnames
sudo vps-redoubt audit --tls example.com --tls panel.example.com:8443

# Show what each check is called
vps-redoubt checks
```

## Scoring

Every evaluated check starts from a perfect **100**:

| Severity | Weight removed on `FAIL` | Weight removed on `WARN` |
| --- | --- | --- |
| critical | 20 | 10 |
| high | 10 | 5 |
| medium | 5 | 2.5 |
| low | 2 | 1 |
| info | 0 | 0 |

`PASS` removes nothing. `SKIP` means the check could not be evaluated (missing file, unavailable probe,
insufficient privileges, no `--tls` target) and is excluded from the score. The score is rounded half-up
and clamped at 0. Grades: **A** ≥ 90, **B** ≥ 80, **C** ≥ 70, **D** ≥ 60, **F** < 60. If no check could be
evaluated, the score is `null` in JSON and `n/a` in text with grade `N/A`.

The score is a conversation starter, not a certification. One critical finding (for example an extra
UID 0 account) matters more than a 90 vs 80 difference.

## Design principles

- **Read-only by design.** Checks only read files and run read-only probes (`ufw status`,
  `systemctl is-active`, `nft list ruleset`, `iptables -S`, `sysctl -n`, `ss -tulpn`, `fail2ban-client ping`).
  The only file the tool writes is the report you explicitly ask for with `-o`.
- **Zero runtime dependencies.** Standard library only, Python 3.9+. Nothing to keep patched, nothing to
  supply-chain audit beyond the code in this repository.
- **Evidence, not verdicts.** Every finding carries the observed value (for example `PermitRootLogin is
  'yes'`) and a concrete fix. The tool does not print password hashes from `/etc/shadow`, only account
  names that have an empty password field.
- **Skip instead of guessing.** When a probe is unavailable or a file cannot be read, the check is marked
  `SKIP` with the reason. A failed probe is never treated as proof that a control is missing.
- **No telemetry.** The tool makes no outbound network connections unless you pass `--tls`, in which case
  it connects only to the TLS targets you named to read their certificates.
- **Tested against fake roots.** Every check is exercised against temporary directory trees, so the test
  suite runs on Linux, macOS and Windows without touching the host it runs on.

## Limitations

- **It does not harden anything.** `vps-redoubt` reports; you (or your configuration management) apply the
  fixes. This is deliberate, but it means the tool is not a one-command server hardener.
- **Static SSH parsing approximates OpenSSH.** Includes are expanded in place and the first value wins,
  matching sshd, but `Match` blocks are excluded from the global evaluation because their effect depends
  on the connecting user and address at login time.
- **Firewall detection is heuristic.** It checks for active ufw, firewalld, nftables or iptables rules.
  Cloud-provider security groups and externally enforced firewalls are outside its view; an active firewall
  here does not mean an inbound port is actually reachable, and an "inactive" result on a host that relies
  on network-level filtering is worth reviewing manually.
- **APT only for automatic updates.** UPD-001 reads APT periodic settings; on RPM-based systems it is
  skipped. Other update mechanisms are not evaluated yet.
- **Permission checks need POSIX metadata.** Running against a fake root on Windows reports FS checks as
  skipped because Windows does not expose POSIX mode bits.
- **TLS checks are optional and online.** `--tls` connects from the machine running the audit, verifies the
  certificate chain and hostname against the system trust store, and does not support IPv6 literal targets
  in this release.
- **Not a compliance scanner.** It is a practical checklist, not a CIS/DISA/PCI audit tool, and it does not
  inspect application code, web-server configuration, container images or user password strength.

## Development

```bash
# Run the test suite directly from a checkout (no install required)
PYTHONPATH=src python3 -m unittest discover -s tests -t . -v

# Or install in editable mode
python3 -m pip install -e .
vps-redoubt checks
```

The project is plain `unittest` with no test dependencies. CI runs the suite on Ubuntu (Python 3.9–3.13),
Windows and macOS (Python 3.12). See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a check, and
[SECURITY.md](SECURITY.md) for how to report a vulnerability.

```text
src/vps_redoubt/
  cli.py          command line entry point
  audit.py        runs the registry, builds the result
  checks/         one module per category; each exports CHECKS
  parsers.py      pure parsers for sshd_config, passwd, shadow, sudoers, sysctl, APT
  scoring.py      severity weights, score and grade
  report.py       text, Markdown and JSON renderers
  context.py      root-tree file access and guarded read-only probes
tests/            unit and end-to-end tests against synthetic host trees
examples/         illustrative sample reports (synthetic host, not a real server)
```

## Roadmap

Small, honest increments — no dates promised:

- More checks: Docker socket access, `auditd` presence, `systemd` unit hardening, more `sysctl` keys.
- Baseline mode: compare two JSON reports and show what changed between audits.
- Documentation and report examples in more languages (contributions welcome).
- Packaging on PyPI once the CLI and report formats have settled.

## Project provenance

`vps-redoubt` is an original project, not a fork. It is developed with AI pair-programming under human
direction, and the test suite plus CI are the contract for every change. Bug reports and review comments
on the checks themselves are especially welcome: a wrong finding is a bug.

## License

[MIT](LICENSE) © 2026 vps-redoubt contributors
