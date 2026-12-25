"""Check registry.

Order here controls the order categories appear in reports. Every check is
read-only: it inspects files and runs read-only probes, and never edits
configuration.
"""

from . import filesystem, firewall, kernel, network, ssh, tls, updates, users

CHECKS = [
    *ssh.CHECKS,
    *users.CHECKS,
    *firewall.CHECKS,
    *updates.CHECKS,
    *filesystem.CHECKS,
    *kernel.CHECKS,
    *network.CHECKS,
    *tls.CHECKS,
]
