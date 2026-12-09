"""
Check catalogue v1.

Each check has a stable ID (never reused, never renumbered), a severity, and a
remediation. A check reads the model and returns the items it found; a check with
no items produces no finding.

Severity means "how likely is this to break traffic":
  high    it breaks routing now, or the next change in this domain will
  medium  it will block a future change, or hides part of the picture
  low     clutter or drift; safe to fix when convenient
  info    worth knowing; may be deliberate
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from ..model import cidr as C
from ..model.build import Allocation, Model

SEVERITIES = ("high", "medium", "low", "info")

WELL_KNOWN_DEFAULTS = (
    ("172.17.0.0/16", "Docker default bridge"),
    ("10.0.0.0/16", "AKS default service CIDR"),
    ("10.244.0.0/16", "AKS kubenet default pod CIDR"),
)

CAPACITY_THRESHOLD = 0.80


@dataclass(frozen=True)
class Check:
    id: str
    severity: str
    title: str
    description: str
    remediation: str
    run: Callable[[Model], list[dict]] = field(repr=False, compare=False)


@dataclass
class Finding:
    id: str
    severity: str
    title: str
    description: str
    remediation: str
    items: list[dict]

    def to_dict(self) -> dict:
        return {"id": self.id, "severity": self.severity, "title": self.title, "description": self.description,
                "remediation": self.remediation, "count": len(self.items), "items": self.items}


def _brief(a: Allocation) -> dict:
    return {"cidr": a.cidr, "kind": a.kind, "owner": a.owner, "subscription": a.subscription,
            "resource_group": a.resource_group, "tenant_status": a.tenant_status,
            "component": a.component, "inferred": a.inferred}


def _where(v) -> dict:
    """Where a VNet lives. Names repeat across subscriptions, so a name alone isn't enough."""
    return {"subscription": v.subscription, "resource_group": v.resource_group}


# --- Overlaps ---------------------------------------------------------------------------

def _summary_over(a: Allocation, b: Allocation) -> bool:
    """`a` is an office route strictly wider than Azure network `b` (172.16.0.0/12 over a
    172.17.0.0/18 VNet). Azure always routes by the most specific prefix, so traffic to `b`
    stays on `b`: a summary that covers a VNet isn't a conflict. An office route of the SAME
    size, or a narrower one inside the VNet, still is."""
    return (a.kind == "branch" and b.kind in ("vnet", "hub")
            and a.net.prefixlen < b.net.prefixlen and b.net.subnet_of(a.net))


def _overlap_class(m: Model, a: Allocation, b: Allocation) -> str:
    if _summary_over(a, b) or _summary_over(b, a):
        return "VNH-OVL-004"
    if a.component is not None and a.component == b.component and m.networked(a.component):
        return "VNH-OVL-001"
    if m.networked(a.component) or m.networked(b.component):
        return "VNH-OVL-002"
    return "VNH-OVL-003"


def overlap_pairs(m: Model):
    """Every pair of overlapping allocations from different owners. Reserved ranges are
    left out: they are meant to cover things (ADR-003 handles VNets inside them)."""
    allocs = sorted((a for a in m.allocations if a.kind != "reserved"), key=lambda a: a.interval)
    for i, a in enumerate(allocs):
        end = a.interval[1]
        for b in allocs[i + 1:]:
            if b.interval[0] > end:
                break  # sorted by start: nothing further along can overlap a
            if a.owner_id != b.owner_id:
                yield a, b


def _overlaps(m: Model) -> dict[str, list[dict]]:
    """Group overlapping allocations into clusters per severity class.

    Twenty VNets on 10.0.0.0/16 are one problem, not 190 pairs, so pairs are merged
    with union-find into clusters of allocations that overlap each other."""
    pairs: dict[str, list[tuple[Allocation, Allocation]]] = {}
    for a, b in overlap_pairs(m):
        pairs.setdefault(_overlap_class(m, a, b), []).append((a, b))

    out: dict[str, list[dict]] = {}
    for cls, plist in pairs.items():
        parent: dict[int, int] = {}

        def find(x: int) -> int:
            while parent.setdefault(x, x) != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        for a, b in plist:
            parent[find(id(a))] = find(id(b))
        clusters: dict[int, dict] = {}
        for a, b in plist:
            c = clusters.setdefault(find(id(a)), {"members": {}, "overlap": []})
            c["members"][id(a)], c["members"][id(b)] = a, b
            lo, hi = max(a.interval[0], b.interval[0]), min(a.interval[1], b.interval[1])
            c["overlap"].append((lo, hi))
        out[cls] = [{"overlap": C.to_cidrs(C.merge(c["overlap"])),
                     "members": [_brief(x) for x in sorted(c["members"].values(), key=lambda x: x.interval)]}
                    for c in clusters.values()]
        out[cls].sort(key=lambda item: C.interval(item["overlap"][0]))
    return out


def _ovl(check_id: str) -> Callable[[Model], list[dict]]:
    """The overlap checks share one computation, kept on the model after the first."""
    def run(m: Model) -> list[dict]:
        cache = getattr(m, "_overlaps", None)
        if cache is None:
            cache = m._overlaps = _overlaps(m)
        return cache.get(check_id, [])
    return run


# --- Addressing -------------------------------------------------------------------------

def _public(m: Model) -> list[dict]:
    return [_brief(a) for a in m.allocations if a.kind != "reserved" and not C.is_private(a.net)]


def _defaults(m: Model) -> list[dict]:
    items = []
    for a in m.allocations:
        if a.kind not in ("vnet", "branch"):
            continue
        for cidr, what in WELL_KNOWN_DEFAULTS:
            if a.net.overlaps(C.net(cidr)):
                items.append({**_brief(a), "default": cidr, "default_is": what})
    return items


def _in_reserved(m: Model) -> list[dict]:
    reserved = [r for r in m.config.reserved]
    items = []
    for a in m.allocations:
        if a.kind != "vnet":
            continue
        for r in reserved:
            if a.net.overlaps(r.cidr):
                items.append({**_brief(a), "reserved": str(r.cidr), "reserved_name": r.name,
                              "reason": r.reason, "review": r.review})
    return items


# --- Routing ----------------------------------------------------------------------------

def _not_advertised(m: Model) -> list[dict]:
    """A VNet peered to a hub-connected VNet, whose range no hub static route covers.
    Branches learn the hub-connected VNet's range, but nothing tells them about the spoke
    behind it, so traffic from the office to that spoke has no route."""
    items = []
    hubs_with_sites = {f"hub:{h['id']}": h for h in m.hubs if h["sites"]}
    for hnode, hub in hubs_with_sites.items():
        statics = [C.net(r["prefix"]) for r in m.static_routes if f"hub:{r['hub_id']}" == hnode]
        transit = [v for v in m.vnets.values() if hnode in v.hub_connected]
        seen: set[str] = set()
        for t in transit:
            for pid in t.peers:
                spoke = m.vnets.get(pid)
                if spoke is None or spoke.hub_connected or spoke.id in seen:
                    continue
                seen.add(spoke.id)
                for p in spoke.prefixes:
                    if not any(C.net(p).subnet_of(s) for s in statics):
                        items.append({"vnet": spoke.name, **_where(spoke), "prefix": p, "peered_to": t.name,
                                      "hub": hub["name"],
                                      "sites": hub["sites"]})
    return items


def _orphan_static(m: Model) -> list[dict]:
    owned = [a for a in m.allocations if a.kind != "reserved"]
    items = []
    for r in m.static_routes:
        n = C.net(r["prefix"])
        if not any(a.net.overlaps(n) for a in owned):
            items.append(dict(r))
    return items


# --- Tenants, cleanup, capacity --------------------------------------------------------------

def _unclassified(m: Model) -> list[dict]:
    by_tenant: dict[str, list[str]] = {}
    for v in m.vnets.values():
        if v.tenant_status in ("unclassified", "unknown"):
            by_tenant.setdefault(v.tenant or "unknown", []).append(v.name)
    return [{"tenant": t, "vnets": sorted(names)} for t, names in sorted(by_tenant.items())]


def _stale(m: Model) -> list[dict]:
    return [dict(p) for p in m.stale_peerings]


def _empty(m: Model) -> list[dict]:
    return [{"vnet": v.name, **_where(v), "prefixes": v.prefixes} for v in m.vnets.values()
            if not v.external and v.subnets is not None and len(v.subnets) == 0]


def _capacity(m: Model) -> list[dict]:
    items = []
    for v in m.vnets.values():
        for s in v.subnets or ():
            # Gateway subnets report placeholder usage (e.g. -1 / -1). Unknown, not empty.
            if s.ips_used is None or s.ips_usable is None or s.ips_usable <= 0 or s.ips_used < 0:
                continue
            ratio = s.ips_used / s.ips_usable
            if ratio >= CAPACITY_THRESHOLD:
                items.append({"vnet": v.name, **_where(v), "subnet": s.name, "prefixes": list(s.prefixes),
                              "used": s.ips_used, "usable": s.ips_usable, "used_pct": round(100 * ratio, 1)})
    return items


def _collection(m: Model) -> list[dict]:
    """What `collect` couldn't read, grouped so 300 identical 403s are one line."""
    groups: dict[tuple[str, str], list[str]] = {}
    for w in m.collection_warnings:
        msg = w["message"].split(" (Request ID")[0]
        groups.setdefault((w["area"], msg), []).append(w["target"])
    return [{"area": area, "message": msg, "count": len(targets), "targets": sorted(targets)[:10]}
            for (area, msg), targets in sorted(groups.items())]


CATALOGUE: tuple[Check, ...] = (
    Check("VNH-OVL-001", "high", "Overlap inside one routing domain",
          "Two networks that are connected (peering, hub connection or Site-to-Site) use the same addresses. "
          "Traffic to the overlapping range goes to whichever route wins, which is usually not what you want.",
          "Re-address the smaller or newer network. Until then, check effective routes on both sides.", _ovl("VNH-OVL-001")),
    Check("VNH-OVL-002", "medium", "Overlap that blocks connectivity",
          "A standalone network, or a separate routing domain, reuses addresses that a connected network already "
          "has. Nothing breaks today, but the two can never be peered or attached to the same hub.",
          "If the standalone network will ever need connectivity, re-address it now while it's small.", _ovl("VNH-OVL-002")),
    Check("VNH-OVL-003", "low", "Isolated duplicate range",
          "Standalone networks reuse the same range. Harmless while they stay isolated.",
          "Fine for throwaway labs. For anything that lives, give it a range from an allocate pool.", _ovl("VNH-OVL-003")),
    Check("VNH-OVL-004", "info", "Office summary route covers an Azure network",
          "An office advertises a route wider than a VNet or hub range (a summary such as 172.16.0.0/12 over "
          "a 172.17.0.0/18 VNet). Azure always routes by the most specific prefix, so traffic to the VNet "
          "stays in Azure and nothing breaks. It's only a conflict if the office really uses those addresses.",
          "Usually nothing to do. If the office uses part of the range, ask for that part to be advertised "
          "on its own: it then shows up as a narrower route under VNH-OVL-001. Tidier still: advertise only "
          "the ranges the office actually uses.", _ovl("VNH-OVL-004")),
    Check("VNH-ADR-001", "high", "Public range used as private",
          "A network uses addresses outside RFC 1918 / RFC 6598. Hosts in it can't reach the real owners of "
          "those public addresses, and a typo here is a common cause.",
          "Unless your organisation owns this public range, re-address to private space.", _public),
    Check("VNH-ADR-002", "info", "Overlaps a well-known default range",
          "The range collides with a default used by Docker or AKS. Containers or clusters created with defaults "
          "won't be able to reach it.",
          "Avoid these ranges for VNets and offices, or set non-default CIDRs on AKS and Docker.", _defaults),
    Check("VNH-ADR-003", "medium", "VNet inside a reserved range",
          "A VNet uses space that the config marks as reserved.",
          "Either move the VNet, or update the reservation if the plan changed.", _in_reserved),
    Check("VNH-RTE-001", "info", "VNet not advertised to branches",
          "A VNet is peered to a hub-connected VNet, but no static route on the hub covers it. Branches never "
          "learn its range, so office traffic to it has no route.",
          "Add a static route on the hub connection (next hop: the NVA or firewall in the transit VNet), "
          "or connect the VNet to the hub directly.", _not_advertised),
    Check("VNH-RTE-002", "low", "Static route to a range nothing owns",
          "A hub static route points at a prefix that no VNet, hub or branch uses. Usually left over from a "
          "deleted VNet. The range shows as free, but a new VNet placed there would have its traffic sent "
          "to the old next hop.",
          "Remove the static route before reusing the range, or recreate what it was meant for.", _orphan_static),
    Check("VNH-TEN-001", "medium", "Peer in an unclassified tenant",
          "A connected VNet lives in a tenant the config doesn't mention. Its ranges are counted as used, "
          "but you haven't said whether that network is part of your estate.",
          "Add the tenant ID to [tenants] include or exclude in vnethawk.toml.", _unclassified),
    Check("VNH-CLN-001", "low", "Disconnected peering",
          "A peering is no longer Connected (usually the other side was deleted). It reserves nothing and "
          "routes nothing.",
          "Delete the peering, or re-create the remote side.", _stale),
    Check("VNH-CLN-002", "info", "VNet with no subnets",
          "The VNet holds address space but has no subnets, so nothing can run in it.",
          "Delete it if it's unused, and its range becomes free.", _empty),
    Check("VNH-CAP-001", "medium", "Subnet almost full",
          f"A subnet has used {int(CAPACITY_THRESHOLD * 100)}% or more of its usable addresses.",
          "Add a subnet from the VNet's free space, or plan a bigger one before scaling out.", _capacity),
    Check("VNH-COL-001", "medium", "Collection incomplete",
          "Some data couldn't be read during collection, usually for lack of permission. Whatever it would have "
          "shown is missing: e.g. without learned routes, office ranges don't count as used.",
          "Grant the missing permission (see the requirements table in the README) and scan again.", _collection),
)

BY_ID = {c.id: c for c in CATALOGUE}


def run_checks(m: Model) -> list[Finding]:
    findings = []
    for c in CATALOGUE:
        items = c.run(m)
        if items:
            findings.append(Finding(c.id, c.severity, c.title, c.description, c.remediation, items))
    findings.sort(key=lambda f: (SEVERITIES.index(f.severity), f.id))
    return findings
