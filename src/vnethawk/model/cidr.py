"""
CIDR arithmetic on integer intervals.

Every network is turned into a closed interval of integers (first address, last
address). Merging, subtracting and measuring intervals is simple and fast; we only
turn results back into CIDR notation at the edges.

Two rules this module exists to get right:

1. Free space must be shown as **aligned** blocks. 256 free addresses are not a /24
   unless they start on a /24 boundary (10.0.4.128–10.0.5.127 holds no /24).
2. Free space inside a VNet is computed **per address prefix**: a subnet can't span
   two of a VNet's prefixes even when they sit next to each other.
"""

from __future__ import annotations

import ipaddress
from typing import Iterable

Interval = tuple[int, int]

# Ranges that are fine to use privately. 100.64.0.0/10 is carrier-grade NAT space
# (RFC 6598), commonly used by overlay networks; it is not public internet space.
PRIVATE_BLOCKS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
)
RFC1918 = PRIVATE_BLOCKS[:3]


def net(cidr: str) -> ipaddress.IPv4Network:
    """Parse a CIDR leniently (host bits allowed). IPv6 is out of scope for v1."""
    n = ipaddress.ip_network(cidr.strip(), strict=False)
    if n.version != 4:
        raise ValueError(f"IPv6 is not supported yet: {cidr}")
    return n


def interval(n: ipaddress.IPv4Network | str) -> Interval:
    if isinstance(n, str):
        n = net(n)
    return int(n.network_address), int(n.broadcast_address)


def ip(i: int) -> str:
    return str(ipaddress.IPv4Address(i))


def merge(intervals: Iterable[Interval]) -> list[Interval]:
    """Sort and join overlapping or touching intervals."""
    out: list[Interval] = []
    for s, e in sorted(intervals):
        if out and s <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


def clip(intervals: Iterable[Interval], outer: Interval) -> list[Interval]:
    """Keep only the parts of `intervals` that fall inside `outer`."""
    lo, hi = outer
    return [(max(s, lo), min(e, hi)) for s, e in intervals if e >= lo and s <= hi]


def subtract(outer: Interval, used: Iterable[Interval]) -> list[Interval]:
    """What's left of `outer` after removing `used`."""
    free: list[Interval] = []
    cur, hi = outer
    for s, e in merge(clip(used, outer)):
        if s > cur:
            free.append((cur, s - 1))
        cur = max(cur, e + 1)
    if cur <= hi:
        free.append((cur, hi))
    return free


def size(intervals: Iterable[Interval]) -> int:
    return sum(e - s + 1 for s, e in intervals)


def to_cidrs(intervals: Iterable[Interval]) -> list[str]:
    """The smallest set of aligned CIDR blocks that exactly covers the intervals."""
    out: list[str] = []
    for s, e in intervals:
        out += [str(n) for n in ipaddress.summarize_address_range(ipaddress.IPv4Address(s), ipaddress.IPv4Address(e))]
    return out


def largest_cidrs(intervals: Iterable[Interval], limit: int = 10) -> list[str]:
    """Free blocks, biggest first (then lowest address)."""
    blocks = to_cidrs(intervals)
    blocks.sort(key=lambda c: (net(c).prefixlen, int(net(c).network_address)))
    return blocks[:limit]


def largest_prefixlen(intervals: Iterable[Interval]) -> int | None:
    """Prefix length of the biggest aligned free block (smaller number = bigger block)."""
    lens = [net(c).prefixlen for c in to_cidrs(intervals)]
    return min(lens) if lens else None


def aligned_blocks(free: Iterable[Interval], prefixlen: int, limit: int = 10) -> tuple[list[str], int]:
    """
    Aligned /`prefixlen` blocks that fit inside the free intervals.

    Returns (the first `limit` blocks, total number of such blocks). The count is
    computed arithmetically, so asking how many /29s fit in a /8 is instant.
    """
    if not 0 <= prefixlen <= 32:
        raise ValueError(f"prefix length must be 0–32, got {prefixlen}")
    block = 1 << (32 - prefixlen)
    found: list[str] = []
    count = 0
    for s, e in free:
        start = -(-s // block) * block  # round up to the next block boundary
        if start + block - 1 > e:
            continue
        n = (e + 1 - start) // block
        count += n
        for i in range(min(n, max(0, limit - len(found)))):
            found.append(f"{ip(start + i * block)}/{prefixlen}")
    return found, count


def is_private(n: ipaddress.IPv4Network) -> bool:
    return any(n.subnet_of(b) for b in PRIVATE_BLOCKS)


def covering_only(nets: Iterable[ipaddress.IPv4Network]) -> list[ipaddress.IPv4Network]:
    """Drop networks that sit inside another one in the same set (keep the summaries)."""
    nets = sorted(set(nets), key=lambda n: (n.prefixlen, int(n.network_address)))
    kept: list[ipaddress.IPv4Network] = []
    for n in nets:
        if not any(n.subnet_of(k) for k in kept):
            kept.append(n)
    return sorted(kept, key=lambda n: int(n.network_address))
