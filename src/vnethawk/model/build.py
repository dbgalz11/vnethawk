"""
Snapshot + config -> model.

Three ideas carry the whole model:

1. **Allocations.** Everything that occupies address space becomes an allocation:
   VNet prefixes (ours and peers'), vWAN hub ranges, office ranges learned over BGP,
   and reserved ranges from config. "Used" means *any* allocation, not just VNets.

2. **Routing domains.** VNets, hubs and sites are nodes; Connected peerings, hub
   connections and Site-to-Site links are edges. Each connected component is a
   routing domain: a set of networks that do, or easily could, exchange traffic.
   An overlap inside one domain is a real conflict; across domains it isn't (yet).
   This is a deliberate over-approximation: peering isn't transitive, but two
   networks in one component are one peering or one route away from needing to talk.

3. **Pools.** Free space only exists inside a boundary. Each pool's free space is
   the pool minus every allocation in it, expressed as aligned CIDR blocks.

Excluded tenants are dropped here, before anything else sees them.
"""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass, field
from functools import cached_property
from typing import Any

from . import cidr as C
from .config import Config, Pool
from .snapshot import Snapshot, Subnet, name_of, resource_group_of, subscription_of

EXPRESSROUTE_ASN = 12076      # Microsoft's side of every ExpressRoute circuit
FIT_SIZES = (16, 20, 22, 24)  # "how many free /N" shown per pool


@dataclass
class Allocation:
    cidr: str
    kind: str                 # vnet | hub | branch | reserved
    owner: str                # display name
    owner_id: str             # graph node id (VNet id, hub:<id>, site:<hub>/<name>, reserved:<name>)
    tenant: str | None
    tenant_status: str        # home | included | unclassified | unknown | config
    component: int | None = None
    inferred: bool = False
    detail: str = ""
    subscription: str | None = None     # display name (or ID when the name isn't readable)
    resource_group: str | None = None   # None for office ranges, reserved ranges, inferred ones

    @cached_property
    def net(self) -> ipaddress.IPv4Network:
        return C.net(self.cidr)

    @cached_property
    def interval(self) -> C.Interval:
        return C.interval(self.net)

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in
                ("cidr", "kind", "owner", "owner_id", "subscription", "resource_group", "tenant", "tenant_status",
                 "component", "inferred", "detail")}


@dataclass
class VNetView:
    id: str
    name: str
    subscription_id: str | None
    tenant: str | None
    tenant_status: str
    external: bool                      # True = not in the snapshot; known only from a peering or hub
    prefixes: list[str]
    subnets: tuple[Subnet, ...] | None
    source: str                         # snapshot | peering | hub-connection | learned-routes
    inferred: bool = False
    hub_connected: list[str] = field(default_factory=list)   # hub node ids
    peers: list[str] = field(default_factory=list)           # Connected peerings, remote VNet ids
    component: int | None = None
    prefix_free: list[dict] = field(default_factory=list)
    subscription_name: str | None = None   # only for subscriptions this scan could read
    resource_group: str | None = None

    @property
    def subscription(self) -> str | None:
        """What to show: the name if we know it, else the ID."""
        return self.subscription_name or self.subscription_id

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name, "subscription_id": self.subscription_id,
            "subscription_name": self.subscription_name, "resource_group": self.resource_group,
            "tenant": self.tenant, "tenant_status": self.tenant_status, "external": self.external,
            "source": self.source, "inferred": self.inferred, "prefixes": self.prefixes,
            "component": self.component, "hub_connected": self.hub_connected, "peers": self.peers,
            "subnets": None if self.subnets is None else [
                {"name": s.name, "prefixes": list(s.prefixes), "ips_used": s.ips_used,
                 "ips_usable": s.ips_usable, "delegation": s.delegation} for s in self.subnets],
            "prefix_free": self.prefix_free,
        }


@dataclass
class PoolView:
    pool: Pool
    size: int
    used: int
    free_intervals: list[C.Interval]

    @property
    def free(self) -> int:
        return self.size - self.used

    def to_dict(self) -> dict:
        fits = {}
        for n in FIT_SIZES:
            if n >= self.pool.cidr.prefixlen:
                first, count = C.aligned_blocks(self.free_intervals, n, limit=3)
                fits[f"/{n}"] = {"count": count, "first": first}
        return {
            "name": self.pool.name, "cidr": str(self.pool.cidr), "purpose": self.pool.purpose,
            "allocate": self.pool.allocate, "suggested": self.pool.suggested,
            "size": self.size, "used": self.used, "free": self.free,
            "used_pct": round(100 * self.used / self.size, 1),
            "largest_free": C.largest_cidrs(self.free_intervals, limit=5),
            "free_blocks": C.to_cidrs(self.free_intervals),
            "fits": fits,
        }


@dataclass
class Model:
    home_tenant: str
    collected_at: str
    config: Config
    vnets: dict[str, VNetView]
    hubs: list[dict]
    allocations: list[Allocation]
    component_of: dict[str, int]
    component_size: dict[int, int]
    pools: list[PoolView]
    stale_peerings: list[dict]
    static_routes: list[dict]
    excluded: list[dict]
    warnings: list[str]
    collection_warnings: list[dict] = field(default_factory=list)

    def networked(self, component: int | None) -> bool:
        """True when the component holds more than one network, i.e. something routes to it."""
        return component is not None and self.component_size.get(component, 1) > 1

    def to_dict(self) -> dict:
        return {
            "home_tenant": self.home_tenant,
            "collected_at": self.collected_at,
            "config": self.config.source,
            "pools": [p.to_dict() for p in self.pools],
            "vnets": [v.to_dict() for v in sorted(self.vnets.values(), key=lambda v: (v.external, v.name.lower()))],
            "hubs": self.hubs,
            "allocations": [a.to_dict() for a in self.allocations],
            "components": {str(c): n for c, n in sorted(self.component_size.items())},
            "stale_peerings": self.stale_peerings,
            "static_routes": self.static_routes,
            "excluded": self.excluded,
            "warnings": self.warnings,
            "collection_warnings": self.collection_warnings,
        }


def _components(nodes: set[str], edges: list[tuple[str, str]]) -> tuple[dict[str, int], dict[int, int]]:
    """Connected components, numbered 1.. in a stable order (sorted node ids)."""
    adj: dict[str, set[str]] = defaultdict(set)
    for a, b in edges:
        adj[a].add(b)
        adj[b].add(a)
    comp: dict[str, int] = {}
    size: dict[int, int] = {}
    for start in sorted(nodes):
        if start in comp:
            continue
        cid = len(size) + 1
        stack, size[cid] = [start], 0
        comp[start] = cid
        while stack:
            n = stack.pop()
            size[cid] += 1
            for m in adj[n]:
                if m not in comp:
                    comp[m] = cid
                    stack.append(m)
    return comp, size


def suggest_pools(allocations: list[Allocation]) -> tuple[Pool, ...]:
    """No config: one pool per private block that something already uses."""
    pools = []
    for block in C.PRIVATE_BLOCKS:
        if any(a.net.overlaps(block) for a in allocations):
            pools.append(Pool(f"{block} (suggested)", block, "suggested from address space in use",
                              allocate=True, suggested=True))
    return tuple(pools)


def build_model(snap: Snapshot, cfg: Config) -> Model:
    home = snap.home_tenant
    home_subs = {s.id for s in snap.subscriptions}
    snap_ids = {v.id for v in snap.vnets}
    warnings: list[str] = []
    excluded: list[dict] = []
    excluded_ids: set[str] = set()

    def tenant_of(resource_id: str) -> str | None:
        sub = subscription_of(resource_id)
        if sub in home_subs:
            return home
        return snap.remote_tenants.get(sub) if sub else None

    def status(tenant: str | None) -> str:
        return cfg.tenant_status(tenant, home)

    sub_names = {s.id.lower(): s.name for s in snap.subscriptions if s.name}

    def sub_label(resource_id: str) -> str | None:
        sub = subscription_of(resource_id)
        return sub_names.get(sub, sub) if sub else None

    def exclude(kind: str, rid: str, tenant: str | None, via: str) -> None:
        if rid not in excluded_ids:
            excluded_ids.add(rid)
            excluded.append({"kind": kind, "name": name_of(rid), "id": rid, "tenant": tenant, "seen_via": via})

    # --- VNets in the snapshot --------------------------------------------------------
    vnets: dict[str, VNetView] = {}
    for v in snap.vnets:
        t = tenant_of(v.id)
        st = status(t)
        if st == "excluded":
            exclude("vnet", v.id, t, "snapshot")
            continue
        vnets[v.id] = VNetView(v.id, v.name, v.subscription_id, t, st, False, list(v.address_prefixes),
                               v.subnets, "snapshot")

    nodes: set[str] = set(vnets)
    edges: list[tuple[str, str]] = []
    stale: list[dict] = []

    def external(rid: str, prefixes, source: str) -> VNetView:
        """A VNet we only know about from the other side (peering or hub connection)."""
        view = vnets.get(rid)
        if view is None:
            t = tenant_of(rid)
            view = vnets[rid] = VNetView(rid, name_of(rid), subscription_of(rid), t, status(t), True, [],
                                         None, source)
            nodes.add(rid)
        for p in prefixes:
            if p not in view.prefixes:
                view.prefixes.append(p)
        return view

    # --- Peerings --------------------------------------------------------------------
    for v in snap.vnets:
        if v.id not in vnets:
            continue
        for p in v.peerings:
            if not p.connected:
                stale.append({"vnet": v.name, "vnet_id": v.id, "peering": p.name, "state": p.state,
                              "remote": name_of(p.remote_vnet_id), "remote_vnet_id": p.remote_vnet_id,
                              "remote_address_prefixes": list(p.remote_address_prefixes)})
                continue
            t = tenant_of(p.remote_vnet_id)
            if p.remote_vnet_id in excluded_ids or status(t) == "excluded":
                exclude("vnet", p.remote_vnet_id, t, f"peering from {v.name}")
                continue
            if p.remote_vnet_id not in snap_ids:
                external(p.remote_vnet_id, p.remote_address_prefixes, "peering")
            vnets[v.id].peers.append(p.remote_vnet_id)
            edges.append((v.id, p.remote_vnet_id))

    # --- vWAN hubs: connections, static routes, sites, learned routes -----------------
    hubs_out: list[dict] = []
    static_routes: list[dict] = []
    pending: list[dict] = []   # non-VNet allocations; created once components are known

    for h in snap.hubs:
        hnode = f"hub:{h.id}"
        ht = tenant_of(h.id)
        nodes.add(hnode)
        pending.append({"cidr": h.address_prefix, "kind": "hub", "owner": h.name, "node": hnode, "tenant": ht,
                        "subscription": sub_label(h.id), "resource_group": resource_group_of(h.id),
                        "detail": "vWAN hub address range (not a VNet; invisible to VNet queries)"})
        missing: list[VNetView] = []

        for conn in h.connections:
            rid = conn.remote_vnet_id
            t = tenant_of(rid)
            if rid in excluded_ids or status(t) == "excluded":
                exclude("vnet", rid, t, f"hub connection {conn.name} on {h.name}")
                continue
            view = vnets[rid] if rid in snap_ids else external(rid, conn.remote_address_prefixes, "hub-connection")
            view.hub_connected.append(hnode)
            edges.append((hnode, rid))
            if not view.prefixes:
                missing.append(view)
            for r in conn.static_routes:
                for p in r.prefixes:
                    static_routes.append({"hub": h.name, "hub_id": h.id, "connection": conn.name,
                                          "vnet": view.name, "vnet_id": rid, "route": r.name,
                                          "prefix": p, "next_hop": r.next_hop})

        # Sites: each one is a node, linked to the hub. Map BGP peer IP -> site.
        peer_site: dict[str, tuple[str, str, int | None]] = {}
        for s in h.sites:
            snode = f"site:{h.id}/{s.name.lower()}"
            nodes.add(snode)
            edges.append((hnode, snode))
            for link in s.links:
                if link.bgp_peer_ip:
                    peer_site[link.bgp_peer_ip] = (s.name, snode, link.asn)

        # Office ranges: routes learned from a site's BGP peer. Keep the covering ones only:
        # 10.80.4.0/24 inside 10.80.0.0/16 from the same site adds nothing.
        # The default route is dropped; it means "send me everything", not "I own everything".
        #
        # Not every BGP peer is an office. The VPN gateway also peers with the hub's own router,
        # whose addresses sit inside the hub's address range (usually .68 and .69). What it hears
        # from there is Azure's side: VNet connections, static routes, other hubs, and ExpressRoute.
        # The AS path tells them apart:
        #   - an office's ASN in the path  -> that office's range, echoed by the hub
        #   - 12076 (Microsoft's ExpressRoute ASN) -> on-premises, over ExpressRoute
        #   - anything else                -> Azure's own; never an office range
        hub_net = C.net(h.address_prefix) if h.address_prefix else None
        site_asn = {link.asn: (s.name, f"site:{h.id}/{s.name.lower()}") for s in h.sites
                    for link in s.links if link.asn}
        from_sites = {r.prefix for r in h.learned_routes if r.source_peer in peer_site}

        def from_hub_router(peer: str) -> bool:
            try:
                return hub_net is not None and ipaddress.ip_address(peer) in hub_net
            except ValueError:
                return False

        by_owner: dict[tuple[str, str, str], set] = defaultdict(set)
        defaults: set[str] = set()
        azure_side: set = set()
        hub_router_routes = 0
        for r in h.learned_routes:
            if (r.origin or "").lower() == "network" or not r.source_peer:
                continue
            n = C.net(r.prefix)
            owner = peer_site.get(r.source_peer)
            detail = f"learned over BGP from {r.source_peer}" + (f" (AS {owner[2]})" if owner and owner[2] else "")
            if owner is None and from_hub_router(r.source_peer):
                hub_router_routes += 1
                asns = [int(a) for a in re.findall(r"\d+", r.as_path or "")]
                site = next((site_asn[a] for a in asns if a in site_asn), None)
                if r.prefix in from_sites or n.prefixlen == 0:
                    continue                                  # already have it from the office itself
                if site:
                    owner = (site[0], site[1], None)
                    detail = f"an office route, relayed by the hub router {r.source_peer} (AS path {r.as_path})"
                elif EXPRESSROUTE_ASN in asns:
                    enode = f"er:{h.id}"
                    if enode not in nodes:
                        nodes.add(enode)
                        edges.append((hnode, enode))
                    owner = (f"ExpressRoute via {h.name}", enode, None)
                    detail = f"on-premises over ExpressRoute, relayed by the hub router (AS path {r.as_path})"
                else:
                    azure_side.add(n)
                    continue
            if owner is None:
                pnode = f"peer:{h.id}/{r.source_peer}"
                if pnode not in nodes:
                    nodes.add(pnode)
                    edges.append((hnode, pnode))
                owner = (f"BGP peer {r.source_peer}", pnode, None)
            if n.prefixlen == 0:
                defaults.add(owner[0])
                continue
            by_owner[(owner[0], owner[1], detail)].add(n)
        for (oname, onode, detail), nets in by_owner.items():
            for n in C.covering_only(nets):
                pending.append({"cidr": str(n), "kind": "branch", "owner": oname, "node": onode,
                                "tenant": ht, "detail": detail})

        # Hub-connected VNets we can't read (another tenant): their ranges still show up
        # as routes the hub itself originates (origin "Network"). Whatever no known VNet,
        # hub or static route explains belongs to one of the missing VNets.
        known = [C.interval(p) for v in vnets.values() for p in v.prefixes]
        known += [C.interval(h.address_prefix)]
        known += [C.interval(r["prefix"]) for r in static_routes]
        known = C.merge(known)

        def unexplained(nets) -> list:
            return C.covering_only({n for n in nets if n.prefixlen > 0 and not C.clip(known, C.interval(n))})

        unexplained_nets = unexplained(C.net(r.prefix) for r in h.learned_routes
                                       if (r.origin or "").lower() == "network")
        if missing and len(missing) == 1 and unexplained_nets:
            view = missing[0]
            view.prefixes = [str(n) for n in unexplained_nets]
            view.inferred, view.source = True, "learned-routes"
        elif unexplained_nets:
            names = ", ".join(m.name for m in missing) or "no connection without address space"
            for n in unexplained_nets:
                pending.append({"cidr": str(n), "kind": "vnet", "owner": f"unattributed ({h.name})", "node": hnode,
                                "tenant": None, "inferred": True,
                                "detail": f"originated by the hub but owned by no known VNet; candidates: {names}"})
        # Azure-side routes from the hub router that no readable VNet explains: a VNet behind a
        # static route, in another hub, or in a tenant we can't read. Still in use, so still counted.
        taken = {C.net(p["cidr"]) for p in pending}
        for n in unexplained(azure_side):
            if n not in taken:
                pending.append({"cidr": str(n), "kind": "vnet", "owner": f"unattributed ({h.name})", "node": hnode,
                                "tenant": None, "inferred": True,
                                "detail": "routed by the hub from Azure's side (another hub, a static route or "
                                          "an unreadable VNet), but no VNet this scan can read owns it"})
        if hub_router_routes:
            warnings.append(f"{h.name}: {hub_router_routes} learned route(s) came from the hub's own router, not "
                            "from an office. They describe Azure's side and aren't counted as office ranges.")
        for m in missing:
            if not m.prefixes:
                warnings.append(f"{m.name} is connected to {h.name} but its address space is unknown "
                                "(no access to its tenant, and no hub route explains it)")

        hubs_out.append({"id": h.id, "name": h.name, "address_prefix": h.address_prefix, "location": h.location,
                         "connections": [c.name for c in h.connections],
                         "sites": [s.name for s in h.sites],
                         "default_route_from": sorted(defaults)})

    # --- Routing domains --------------------------------------------------------------
    comp, comp_size = _components(nodes, edges)
    for v in vnets.values():
        v.component = comp.get(v.id)
        v.subscription_name = sub_names.get((v.subscription_id or "").lower())
        v.resource_group = resource_group_of(v.id)
    for hd in hubs_out:
        hd["component"] = comp.get(f"hub:{hd['id']}")

    # --- Allocations ------------------------------------------------------------------
    allocs: list[Allocation] = []
    for v in vnets.values():
        how = {"snapshot": "", "peering": "address space recorded on the peering",
               "hub-connection": "address space recorded on the hub connection",
               "learned-routes": "inferred from routes the hub originates"}[v.source]
        for p in v.prefixes:
            allocs.append(Allocation(p, "vnet", v.name, v.id, v.tenant, v.tenant_status, v.component,
                                     v.inferred, ("external VNet; " + how) if v.external else how,
                                     v.subscription, v.resource_group))
    for p in pending:
        t = p["tenant"]
        allocs.append(Allocation(p["cidr"], p["kind"], p["owner"], p["node"], t,
                                 status(t) if t else "unknown", comp.get(p["node"]),
                                 p.get("inferred", False), p["detail"],
                                 p.get("subscription"), p.get("resource_group")))
    for r in cfg.reserved:
        allocs.append(Allocation(str(r.cidr), "reserved", r.name, f"reserved:{r.name}", None, "config", None,
                                 False, r.reason + (f" (review {r.review})" if r.review else "")))
    allocs.sort(key=lambda a: (a.interval[0], a.net.prefixlen, a.owner.lower()))

    for v in vnets.values():
        if v.tenant_status == "unknown":
            warnings.append(f"{v.name}: tenant unknown (subscription {v.subscription_id} isn't readable "
                            "and wasn't resolved); treated as unclassified")

    # --- Pools: free = pool minus every allocation in it ---------------------------------
    pools = cfg.pools or suggest_pools([a for a in allocs if C.is_private(a.net)])
    used_all = C.merge(a.interval for a in allocs)
    pool_views = []
    for pool in pools:
        outer = C.interval(pool.cidr)
        free = C.subtract(outer, used_all)
        pool_views.append(PoolView(pool, pool.cidr.num_addresses, pool.cidr.num_addresses - C.size(free), free))

    # --- Free space inside each VNet prefix ------------------------------------------------
    # Minus its subnets, and minus anything *else in the same routing domain* that uses part
    # of the prefix (an office range, another VNet): a subnet there would be a live conflict.
    # Overlaps with standalone networks don't count; they don't route (see VNH-OVL-002/003).
    #
    # One exception: an office route that covers the WHOLE prefix (a summary like 172.16.0.0/12
    # over a 172.17.0.0/18 VNet). Azure always prefers the VNet's own, more specific range, so
    # the summary takes nothing away inside the VNet. It's listed as `covered_by`, not subtracted;
    # otherwise one summary route would make every VNet under it look full.
    for v in vnets.values():
        if v.subnets is None:
            continue
        subnet_iv = [C.interval(p) for s in v.subnets for p in s.prefixes]
        same_domain = [a for a in allocs if a.owner_id != v.id and a.kind != "reserved"
                       and v.component is not None and a.component == v.component
                       and comp_size.get(v.component, 1) > 1]
        for p in v.prefixes:
            n = C.net(p)
            overlapping = [a for a in same_domain if a.net.overlaps(n)]
            covering = [a for a in overlapping if a.kind == "branch" and n.subnet_of(a.net)]
            blocked = [a for a in overlapping if a not in covering]
            free = C.subtract(C.interval(p), subnet_iv + [a.interval for a in blocked])
            brief = lambda xs: [{"cidr": a.cidr, "owner": a.owner, "kind": a.kind} for a in xs]
            v.prefix_free.append({"prefix": p, "free": C.size(free),
                                  "largest_free": C.largest_cidrs(free, limit=3),
                                  "free_blocks": C.to_cidrs(free),
                                  "blocked_by": brief(blocked),
                                  "covered_by": brief(covering)})

    return Model(home, snap.collected_at, cfg, vnets, hubs_out, allocs, comp, comp_size, pool_views,
                 stale, static_routes, excluded, warnings, list(snap.collection_warnings))


def model_summary(m: Model) -> dict[str, Any]:
    vn = list(m.vnets.values())
    return {
        "vnets": sum(not v.external for v in vn),
        "external_vnets": sum(v.external for v in vn),
        "hubs": len(m.hubs),
        "branch_ranges": sum(a.kind == "branch" for a in m.allocations),
        "routing_domains": sum(1 for n in m.component_size.values() if n > 1),
        "standalone_vnets": sum(1 for v in vn if not m.networked(v.component)),
        "excluded": len(m.excluded),
    }
