# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x (current) | Yes |
| < 0.1.0 | No |

vps-redoubt is at an early stage (0.1.x). Security fixes are released on the `main` branch and tagged as
patch releases.

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

1. Use GitHub's private vulnerability reporting: open the repository's **Security** tab and click
   **Report a vulnerability**. This creates a private advisory visible only to you and the maintainers.
2. If private reporting is unavailable, open a regular issue that only asks for a private contact channel.
   Do not include exploit details, proof-of-concept code or affected host details in the public issue.

Useful reports include:

- the affected version (`vps-redoubt --version`) and Python version;
- the check ID (for example `SSH-001`) or command involved;
- what you expected to happen and what actually happened;
- a minimal reproduction (a fake `--root` tree or the relevant snippet of the inspected file, with secrets
  removed).

You can expect an initial acknowledgement within a few days. This is a volunteer-run project, so timelines
are best-effort; we will keep you updated in the advisory thread and credit you in the release notes unless
you prefer otherwise.

## Scope

In scope:

- vulnerabilities in the tool's own code (for example command injection through probed data, unsafe file
  handling, or code execution caused by parsing a crafted config file);
- checks that leak secrets into reports or logs (for example printing `/etc/shadow` hashes);
- checks that modify the host despite the read-only design;
- significant false negatives or misleading results with a clear security impact.

Out of scope:

- findings about the host being audited (a low score is the tool working as intended);
- the security posture of third-party tools that vps-redoubt probes (`ufw`, `nft`, `ss`, etc.);
- missing checks or hardening features that do not cause incorrect or dangerous behaviour — please open a
  regular feature request for those.

## How the tool handles sensitive data

- **Read-only:** checks only read files and run read-only probes. Nothing on the host is modified; the only
  write is the report file you explicitly request with `-o`.
- **No password hashes in output:** `USER-002` reports account names with an empty password field, never
  the contents of `/etc/shadow`.
- **No telemetry:** the tool makes no outbound network connection unless `--tls` is passed, in which case it
  connects only to the targets you specify.
- **Reports can still be sensitive:** JSON, Markdown and text reports include usernames, hostnames, paths,
  configuration values and listening services. Review a report before attaching it to a public issue.

## Safe usage tips

- Run `vps-redoubt audit` read-only first, then apply fixes yourself, keeping a second SSH session open while
  changing SSH or firewall settings.
- Treat `vps-redoubt` as a checklist assistant, not as a guarantee that a server is secure.
