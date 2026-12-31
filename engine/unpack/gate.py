"""The §2 gate in front of everything that emulates or runs a sample. Fails closed.

``check`` collects the host facts itself and is what ``emulate`` / ``dynamic`` call; it takes no override.
``evaluate`` is the pure decision. Every requirement must hold:

* ``emulation.enabled`` is true (``dynamic.enabled`` as well for a run of the sample);
* the host name is in ``emulation.allowed_hosts``;
* the firmware identifies a virtual machine;
* no network adapter is up, except those named in ``emulation.host_only_adapters`` that have no gateway
  (``require_host_only_network: false`` does not switch this off). The one exception is the analyst's own choice in
  config\\pipeline.json: ``emulation.allow_network`` / ``dynamic.allow_network`` true runs it with the network up, at
  their own risk; the result then carries ``network_up`` and its tag says NETWORK UP. Never set by malnex or an agent;
* the analyst confirmed this very sample by its full SHA-256;
* for a dynamic run, the analyst also confirmed that a revertible VM snapshot was taken.
"""

from __future__ import annotations

import hashlib
import json
import socket
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_VM_MARKS = ("vmware", "virtualbox", "innotek", "qemu", "kvm", "xen", "parallels", "bochs", "bhyve", "virtual machine")
_ADAPTER_QUERY = (
    "$ErrorActionPreference='Stop'; "
    "$routes=@(Get-NetRoute -ErrorAction Stop | Where-Object { $_.DestinationPrefix -in '0.0.0.0/0','::/0' } | "
    "ForEach-Object { $_.ifIndex }); "
    "$items=@(Get-NetAdapter -IncludeHidden | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { "
    "[pscustomobject]@{name=[string]$_.Name; gateway=($routes -contains $_.ifIndex)} }); "
    "ConvertTo-Json -Compress -InputObject @($items)")


class GateRefused(PermissionError):
    """Emulation / execution was refused; the message lists every reason."""


@dataclass(frozen=True)
class HostFacts:
    hostname: str = ""
    vm: bool = False
    vm_detail: str = "unknown"
    #: (adapter name, has a default gateway); ``None``: could not be determined.
    adapters_up: Optional[Tuple[Tuple[str, bool], ...]] = None


@dataclass(frozen=True)
class GateResult:
    allowed: bool
    mode: str
    reasons: Tuple[str, ...]
    sample_sha256: str = ""
    #: requirements the analyst waived in config (allow_network): the run goes ahead and its result says so
    warnings: Tuple[str, ...] = ()

    @property
    def tag(self) -> str:
        base = "[DYNAMIC]" if self.mode == "dynamic run" else "[EMULATED]"
        return base[:-1] + ", NETWORK UP]" if self.warnings else base

    def require(self) -> "GateResult":
        if not self.allowed:
            raise GateRefused("{0} refused: {1}".format(self.mode, "; ".join(self.reasons)))
        return self

    def to_dict(self) -> Dict[str, Any]:
        return {"allowed": self.allowed, "mode": self.mode, "reasons": list(self.reasons), "sample": self.sample_sha256,
                "warnings": list(self.warnings)}


def _firmware() -> Tuple[bool, str]:
    try:
        import winreg

        values = []
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\BIOS") as key:
            for name in ("SystemManufacturer", "SystemProductName", "BIOSVendor"):
                try:
                    values.append(str(winreg.QueryValueEx(key, name)[0]))
                except OSError:
                    pass
        text = " / ".join(values)
        return any(mark in text.lower() for mark in _VM_MARKS), text or "no firmware identification"
    except Exception as exc:
        return False, "firmware not readable ({0})".format(type(exc).__name__)


def parse_adapters(text: str) -> Optional[Tuple[Tuple[str, bool], ...]]:
    try:
        items = json.loads(text)
        if not isinstance(items, list):
            return None
        return tuple((str(item["name"]), bool(item["gateway"])) for item in items)
    except (ValueError, KeyError, TypeError):
        return None


def _adapters() -> Optional[Tuple[Tuple[str, bool], ...]]:
    try:
        done = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", _ADAPTER_QUERY],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return None
    return parse_adapters(done.stdout) if done.returncode == 0 else None


def host_facts() -> HostFacts:
    vm, detail = _firmware()
    return HostFacts(socket.gethostname(), vm, detail, _adapters())


def _section(config: Any, name: str) -> Dict[str, Any]:
    value = config.get(name) if isinstance(config, dict) else None
    return value if isinstance(value, dict) else {}


def evaluate(config: Dict[str, Any], facts: HostFacts, sample_sha256: str, confirm_sha256: str, dynamic: bool = False,
             snapshot_confirmed: bool = False) -> GateResult:
    """Pure decision from collected facts. All unmet requirements are listed."""
    mode = "dynamic run" if dynamic else "emulation"
    settings = _section(config, "emulation")
    reasons: List[str] = []
    if settings.get("enabled") is not True:
        reasons.append("emulation.enabled is not true")
    if dynamic and _section(config, "dynamic").get("enabled") is not True:
        reasons.append("dynamic.enabled is not true")
    allowed = settings.get("allowed_hosts")
    hosts = {str(item).strip().lower() for item in allowed if str(item).strip()} if isinstance(allowed, (list, tuple)) else set()
    if not facts.hostname or facts.hostname.lower() not in hosts:
        reasons.append("host {0!r} is not in emulation.allowed_hosts".format(facts.hostname))
    if facts.vm is not True:
        reasons.append("not a virtual machine ({0})".format(facts.vm_detail))
    network: List[str] = []
    if facts.adapters_up is None:
        network.append("network adapters could not be checked")
    else:
        names = settings.get("host_only_adapters")
        host_only = {str(item).lower() for item in names} if isinstance(names, (list, tuple)) else set()
        for name, gateway in facts.adapters_up:
            if name.lower() not in host_only:
                network.append("network adapter {0!r} is up and not listed in emulation.host_only_adapters".format(name))
            elif gateway:
                network.append("adapter {0!r} is listed as host-only but has a default gateway".format(name))
    # the analyst's own waiver, per mode: emulation.allow_network does not open a dynamic run
    waived = _section(config, "dynamic" if dynamic else "emulation").get("allow_network") is True
    warnings = tuple("network up, allowed at the analyst's own risk ({0}.allow_network): {1}".format(
        "dynamic" if dynamic else "emulation", item) for item in network) if waived else ()
    if not waived:
        reasons.extend(network)
    if not re.fullmatch(r"[0-9a-f]{64}", sample_sha256 or ""):
        reasons.append("the sample could not be hashed")
    elif not isinstance(confirm_sha256, str) or confirm_sha256.strip().lower() != sample_sha256:
        reasons.append("the analyst has not confirmed this sample (pass its full SHA-256)")
    if dynamic and snapshot_confirmed is not True:
        reasons.append("the analyst has not confirmed a revertible VM snapshot")
    return GateResult(not reasons, mode, tuple(reasons), sample_sha256, warnings)


def check(config: Dict[str, Any], sample: Path, confirm_sha256: str = "", dynamic: bool = False,
          snapshot_confirmed: bool = False) -> GateResult:
    """Decision for this host and this sample. Any error is a refusal."""
    try:
        digest = hashlib.sha256(Path(sample).read_bytes()).hexdigest()
    except OSError:
        digest = ""
    try:
        return evaluate(config, host_facts(), digest, confirm_sha256, dynamic, snapshot_confirmed)
    except Exception as exc:
        return GateResult(False, "dynamic run" if dynamic else "emulation", ("gate error: " + type(exc).__name__,), digest)