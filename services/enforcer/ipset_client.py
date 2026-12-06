"""Thin subprocess wrapper over the ipset/iptables CLIs (FR-7.1, FR-7.2). The ipset sets rely on
their own 'timeout' feature to auto-expire blocks in the kernel — no separate expiry poller
removes entries early; reconcile_expired_blocks() in enforcer.py handles the DB-side status
bookkeeping only.

Two sets are maintained (one per address family) because a single hash:ip set is single-family —
add() picks the right one based on the IP's version so IPv6 hosts (e.g. a phone scanning over its
fe80:: link-local address) actually get blocked instead of silently failing against a family-inet
set. ensure_firewall_rules() inserts the INPUT/FORWARD DROP rules that make ipset membership
actually enforced; without it the sets are just bookkeeping and no traffic is dropped.

On platforms without ipset/iptables (e.g. macOS dev machines) the client operates in DB-only
mode: all block decisions are still persisted and surfaced on the dashboard, but no kernel-level
packet filtering is applied."""
from __future__ import annotations

import ipaddress
import logging
import shutil
import subprocess
from typing import Callable, Optional

logger = logging.getLogger("enforcer.ipset")

Runner = Callable[[list], object]


class IpsetClient:
    def __init__(
        self,
        set_name_v4: str = "nidps_blocklist",
        set_name_v6: str = "nidps_blocklist6",
        runner: Optional[Runner] = None,
    ):
        self._set_name_v4 = set_name_v4
        self._set_name_v6 = set_name_v6
        self._runner = runner or self._default_runner
        # DB-only mode when ipset is unavailable (macOS, containers without cap_net_admin, etc.)
        self._available = runner is not None or shutil.which("ipset") is not None
        if not self._available:
            logger.warning(
                "ipset not found — enforcer running in DB-only mode: blocks are recorded and "
                "shown on the dashboard but no kernel-level packet filtering is applied. "
                "Install ipset + iptables for real traffic blocking."
            )

    @staticmethod
    def _default_runner(argv: list) -> object:
        return subprocess.run(argv, capture_output=True, text=True, check=False)

    def run(self, argv: list) -> object:
        if not self._available:
            return None
        return self._runner(argv)

    def _run_checked(self, argv: list) -> object:
        """Like run(), but log a warning on a non-zero exit so a failing ipset/iptables write
        isn't swallowed silently (the failure mode behind a mysteriously empty blocklist)."""
        if not self._available:
            logger.debug("db-only mode: skipping %s", " ".join(map(str, argv)))
            return None
        result = self._runner(argv)
        rc = getattr(result, "returncode", 0)
        if rc not in (0, None):
            stderr = (getattr(result, "stderr", "") or "").strip()
            logger.warning(
                "command failed (rc=%s): %s%s",
                rc, " ".join(map(str, argv)), f" -- {stderr}" if stderr else "",
            )
        return result

    def _set_for(self, ip: str) -> str:
        if ipaddress.ip_address(ip).version == 6:
            return self._set_name_v6
        return self._set_name_v4

    def ensure_set_exists(self) -> None:
        self._run_checked([
            "ipset", "create", self._set_name_v4, "hash:ip",
            "family", "inet", "timeout", "0", "-exist",
        ])
        self._run_checked([
            "ipset", "create", self._set_name_v6, "hash:ip",
            "family", "inet6", "timeout", "0", "-exist",
        ])

    def ensure_firewall_rules(self) -> None:
        for binary, set_name in (
            ("iptables", self._set_name_v4),
            ("ip6tables", self._set_name_v6),
        ):
            for chain in ("INPUT", "FORWARD"):
                rule = ["-m", "set", "--match-set", set_name, "src", "-j", "DROP"]
                check = self.run([binary, "-C", chain, *rule])
                if getattr(check, "returncode", 1) != 0:
                    self._run_checked([binary, "-I", chain, *rule])

    def add(self, ip: str, timeout_s: int) -> None:
        self._run_checked(["ipset", "add", self._set_for(ip), ip, "timeout", str(int(timeout_s)), "-exist"])

    def remove(self, ip: str) -> None:
        self._run_checked(["ipset", "del", self._set_for(ip), ip])
