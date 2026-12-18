"""Look up candidate hostnames for public TCP peers in the local Windows DNS cache."""

from collections import defaultdict
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess


# Only matching, live A/AAAA answers leave the child process. Entry is the
# queried name; Name can instead be the final CDN hostname in a CNAME chain.
_CACHE_QUERY = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$wanted = @{}
foreach ($address in [Console]::In.ReadToEnd().Split(',')) {
    $wanted[([IPAddress]$address).MapToIPv6()] = $address
}
$hits = @(foreach ($row in Get-DnsClientCache) {
    if ($row.Type -notin 1,28 -or $row.Section -ne 1 -or
        $row.Status -ne 0 -or $row.TimeToLive -le 0) { continue }
    $ip = $row.Data -as [IPAddress]
    if (!$ip) { continue }
    $address = $wanted[$ip.MapToIPv6()]
    if ($address) {
        $name = if ($row.Entry) { $row.Entry } else { $row.Name }
        [PSCustomObject]@{ip=$address; name=$name}
    }
})
ConvertTo-Json -InputObject $hits -Compress
"""


def _domain(name):
    if not isinstance(name, str) or not name.isascii():
        return None
    name = name.removesuffix(".").lower()
    if len(name) > 253 or re.search(r"\bsk-[a-z0-9-]{8}", name):
        return None
    labels = name.split(".")
    if len(labels) < 2 or labels[-1].isdigit():
        return None
    if all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in labels):
        return name


def lookup_cached_domains(addresses: set[str]) -> dict[str, tuple[str, ...]]:
    """Return candidates keyed by the supplied IP strings, never proof of process ownership."""
    requested = {}
    for text in addresses:
        if not isinstance(text, str) or "%" in text:
            continue
        try:
            ip = ipaddress.ip_address(text)
        except ValueError:
            continue
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if ip.is_global and not ip.is_multicast and not (ip.version == 6 and ip.is_site_local):
            requested[text] = str(ip)
    if not requested:
        return {}

    wanted = set(requested.values())
    try:
        shell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        output = subprocess.check_output(
            [str(shell), "-NoProfile", "-NonInteractive", "-Command", _CACHE_QUERY],
            input=",".join(sorted(wanted)).encode("ascii"), stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=5)
        rows = json.loads(output)
        if not isinstance(rows, list):
            raise ValueError
    except (KeyError, OSError, subprocess.SubprocessError, ValueError):
        raise RuntimeError("无法读取 Windows DNS 缓存") from None

    hits = defaultdict(set)
    for row in rows:
        if isinstance(row, dict) and isinstance(row.get("ip"), str) and row["ip"] in wanted:
            name = _domain(row.get("name"))
            if name:
                hits[row["ip"]].add(name)
    return {text: tuple(sorted(hits[ip])) for text, ip in requested.items() if ip in hits}
