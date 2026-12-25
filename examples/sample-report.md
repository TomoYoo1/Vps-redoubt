# vps-redoubt audit report

- **Score:** 70/100 (grade C)
- **Host:** Ubuntu 24.04.1 LTS (Linux 6.8.0-51-generic)
- **Root:** `/`
- **Generated:** 2026-12-25T07:30:00Z
- **Summary:** 14 passed, 2 warnings, 4 failed, 2 skipped

## Findings

| Check | Severity | Status | Finding |
| --- | --- | --- | --- |
| `SSH-001` SSH root login is disabled | high | FAIL | PermitRootLogin is 'yes': root may log in over SSH with a password. |
| `SSH-002` SSH password authentication is disabled | high | FAIL | PasswordAuthentication is 'yes'; accounts can be attacked by password guessing. |
| `SSH-003` Empty SSH passwords are rejected | high | PASS | PermitEmptyPasswords no |
| `SSH-004` SSH MaxAuthTries is limited to 4 or fewer | medium | WARN | MaxAuthTries is 6; values above 4 allow more authentication attempts per connection. |
| `SSH-005` SSH X11 forwarding is disabled | low | PASS | X11Forwarding no |
| `SSH-006` SSH public key authentication is enabled | high | PASS | PubkeyAuthentication yes |
| `USER-001` No extra UID 0 accounts exist | critical | PASS | Only 'root' has UID 0 (2 accounts checked). |
| `USER-002` No account has an empty password field | critical | PASS | 2 shadow entries checked; none has an empty password. |
| `SUDO-001` sudo rules do not grant NOPASSWD | high | PASS | 1 sudoers file(s) checked; no NOPASSWD rules. |
| `AUTH-001` fail2ban is active | low | FAIL | fail2ban does not appear to be installed or running. |
| `FW-001` A host firewall is active | high | PASS | ufw reports 'Status: active'. |
| `UPD-001` Unattended security updates are enabled | medium | FAIL | APT::Periodic::Unattended-Upgrade is '0' (expected '1'); security updates may not be installed automatically. |
| `UPD-002` No system restart is pending | low | WARN | A reboot is pending: /var/run/reboot-required exists. Triggered by: linux-image-generic. Running services still use the old kernel or libraries. |
| `FS-001` /etc/shadow is protected from other users | critical | PASS | /etc/shadow has mode 0640. |
| `FS-002` Account databases are not writable by other users | critical | PASS | Not writable by group or others: /etc/passwd, /etc/group. |
| `FS-003` SSH host private keys are not accessible to other users | high | PASS | 1 host private key(s) are readable only by their owner. |
| `FS-004` SSH authorized_keys files are not writable by other users | high | PASS | 2 authorized_keys file(s) and their .ssh directories are not writable by group or others. |
| `SYS-001` TCP SYN cookies are enabled | medium | PASS | net.ipv4.tcp_syncookies = 1 (from runtime kernel value). |
| `SYS-002` Address space layout randomisation is fully enabled | low | PASS | kernel.randomize_va_space = 2 (from runtime kernel value). |
| `NET-001` No high-risk services are exposed to the public internet | high | PASS | 2 public listener(s) checked; none is on the high-risk port list. |
| `DOCKER-001` Docker daemon is not exposed over plain TCP | high | SKIP | /etc/docker/daemon.json not found (Docker may not be installed or uses default settings). |
| `TLS-001` TLS certificates are valid for at least 15 days | medium | SKIP | No --tls targets were given; certificate expiry was not checked. |

## Remediation

### SSH-001: SSH root login is disabled (FAIL, high)

PermitRootLogin is 'yes': root may log in over SSH with a password.

**Suggested fix:** Set `PermitRootLogin no` in /etc/ssh/sshd_config (or a drop-in under /etc/ssh/sshd_config.d/), run `sshd -t`, reload sshd, and keep a second sudo-capable session open until you confirm you can still log in.

### SSH-002: SSH password authentication is disabled (FAIL, high)

PasswordAuthentication is 'yes'; accounts can be attacked by password guessing.

**Suggested fix:** Set `PasswordAuthentication no` (and usually `KbdInteractiveAuthentication no`) after confirming key-based login works for every user who needs SSH.

### SSH-004: SSH MaxAuthTries is limited to 4 or fewer (WARN, medium)

MaxAuthTries is 6; values above 4 allow more authentication attempts per connection.

**Suggested fix:** Set `MaxAuthTries 4` (or lower) in /etc/ssh/sshd_config, then run `sshd -t` and reload sshd.

### AUTH-001: fail2ban is active (FAIL, low)

fail2ban does not appear to be installed or running.

**Suggested fix:** Install fail2ban (`apt install fail2ban` or `dnf install fail2ban`) and enable the sshd jail, or disable SSH password authentication so brute-force protection matters less.

### UPD-001: Unattended security updates are enabled (FAIL, medium)

APT::Periodic::Unattended-Upgrade is '0' (expected '1'); security updates may not be installed automatically.

**Suggested fix:** Install and enable unattended-upgrades (`apt install unattended-upgrades`), then make sure /etc/apt/apt.conf.d/20auto-upgrades contains `APT::Periodic::Update-Package-Lists "1";` and `APT::Periodic::Unattended-Upgrade "1";`.

### UPD-002: No system restart is pending (WARN, low)

A reboot is pending: /var/run/reboot-required exists. Triggered by: linux-image-generic. Running services still use the old kernel or libraries.

**Suggested fix:** Schedule a reboot during a maintenance window (after confirming you can log back in) so the new kernel and libraries take effect. On Ubuntu you can check why with `cat /var/run/reboot-required.pkgs`.
