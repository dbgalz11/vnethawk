"""
Read an Azure estate into a snapshot (docs/snapshot-format.md).

Where each piece comes from:

    Resource Graph (one query, every subscription)   subscriptions, VNets + subnets + peerings,
                                                     vWAN hubs, VPN gateways, VPN sites
    ARM, per VNet                                    subnet usage (IPs used / usable)
    ARM, per hub                                     hub VNet connections + static routes
    ARM, per VPN gateway (async: 202, then poll)     BGP learned routes -> office ranges
    ARM, unauthenticated                             tenant of each peer subscription we can't read

Resource Graph is the fast path: one paged query instead of a call per subscription.
It doesn't carry usage, hub connections or learned routes, so those are ARM calls.

Only the VNet query is essential. Everything else degrades: a call that fails becomes
a warning in the snapshot (and finding VNH-COL-001 in the report), and the scan goes on.
IPv6 prefixes are skipped; v1 is IPv4 only.
"""

from __future__ import annotations

import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Callable

from vnethawk import __version__

from ..model.snapshot import FORMAT, name_of, subscription_of
from .arm import NETWORK_API, Arm, ArmError

LEARNED_ROUTES_ACTION = "Microsoft.Network/vpnGateways/getLearnedRoutes/action"

Q_SUBSCRIPTIONS = """resourcecontainers
| where type == 'microsoft.resources/subscriptions'
| project subscriptionId, name, state = tostring(properties.state), tenantId
| order by subscriptionId asc"""

Q_VNETS = """resources
| where type =~ 'microsoft.network/virtualnetworks'
| project id, name, subscriptionId, resourceGroup, location, tenantId,
          addressPrefixes = properties.addressSpace.addressPrefixes,
          subnets = properties.subnets,
          peerings = properties.virtualNetworkPeerings
| order by id asc"""

Q_HUBS = """resources
| where type =~ 'microsoft.network/virtualhubs'
| project id, name, location, subscriptionId, addressPrefix = tostring(properties.addressPrefix)
| order by id asc"""

Q_VPN_GATEWAYS = """resources
| where type =~ 'microsoft.network/vpngateways'
| project id, name, hubId = tostring(properties.virtualHub.id), connections = properties.connections
| order by id asc"""

Q_VPN_SITES = """resources
| where type =~ 'microsoft.network/vpnsites'
| project id, name, links = properties.vpnSiteLinks, bgp = properties.bgpProperties
| order by id asc"""


def _v4(prefixes: Any) -> list[str]:
    return [p for p in (prefixes or []) if isinstance(p, str) and ":" not in p]


def _props(obj: Any) -> dict:
    return (obj or {}).get("properties") or {}


def _id(obj: Any) -> str | None:
    return (obj or {}).get("id")


# --- Pure normalisers: Azure JSON in, snapshot JSON out. Tested directly. ----------------

def normalise_subnet(s: dict, usage: dict[str, tuple[int, int]] | None) -> dict:
    p = _props(s)
    prefixes = p.get("addressPrefixes") or ([p["addressPrefix"]] if p.get("addressPrefix") else [])
    delegations = p.get("delegations") or []
    used, usable = (usage or {}).get(s.get("name", "").lower(), (None, None))
    return {
        "name": s.get("name"),
        "prefixes": _v4(prefixes),
        "ips_used": used,
        "ips_usable": usable,
        "delegation": _props(delegations[0]).get("serviceName") if delegations else None,
        "nsg": name_of(_id(p.get("networkSecurityGroup"))) if _id(p.get("networkSecurityGroup")) else None,
        "route_table": name_of(_id(p.get("routeTable"))) if _id(p.get("routeTable")) else None,
    }


def normalise_peering(pe: dict) -> dict | None:
    p = _props(pe)
    remote = _id(p.get("remoteVirtualNetwork"))
    if not remote:
        return None
    # remoteVirtualNetworkAddressSpace is the remote side's current space (kept in sync);
    # remoteAddressSpace is what it was when the peering was made. Prefer the current one.
    space = (p.get("remoteVirtualNetworkAddressSpace") or p.get("remoteAddressSpace") or {}).get("addressPrefixes")
    return {"name": pe.get("name"), "remote_vnet_id": remote, "state": p.get("peeringState") or "Unknown",
            "remote_address_prefixes": _v4(space)}


def normalise_vnet(row: dict, usage: dict[str, tuple[int, int]] | None) -> dict:
    subnets = row.get("subnets")
    return {
        "id": row["id"], "name": row["name"], "subscription_id": row.get("subscriptionId"),
        "resource_group": row.get("resourceGroup"), "location": row.get("location"),
        "address_prefixes": _v4(row.get("addressPrefixes")),
        "subnets": [normalise_subnet(s, usage) for s in subnets] if isinstance(subnets, list) else [],
        "peerings": [x for x in (normalise_peering(pe) for pe in row.get("peerings") or []) if x],
    }


def parse_usages(values: list[dict]) -> dict[str, tuple[int, int]]:
    """VNet usages API -> {subnet name: (used, usable)}. Gateway subnets report placeholders
    (-1); they're passed through and the model treats them as unknown."""
    out = {}
    for u in values:
        if u.get("id") and u.get("currentValue") is not None and u.get("limit") is not None:
            out[name_of(u["id"]).lower()] = (int(u["currentValue"]), int(u["limit"]))
    return out


def normalise_connection(c: dict) -> dict | None:
    p = _props(c)
    remote = _id(p.get("remoteVirtualNetwork"))
    if not remote:
        return None
    statics = ((p.get("routingConfiguration") or {}).get("vnetRoutes") or {}).get("staticRoutes") or []
    return {
        "name": c.get("name"),
        "remote_vnet_id": remote,
        "remote_address_prefixes": [],   # ARM doesn't record it; the model infers it when it must
        "static_routes": [{"name": r.get("name"), "prefixes": _v4(r.get("addressPrefixes")),
                           "next_hop": r.get("nextHopIpAddress")} for r in statics if _v4(r.get("addressPrefixes"))],
    }


def normalise_site(row: dict) -> dict:
    links = []
    for link in row.get("links") or []:
        lp = _props(link)
        bgp = lp.get("bgpProperties") or {}
        links.append({"name": link.get("name"), "bgp_peer_ip": bgp.get("bgpPeeringAddress"),
                      "asn": int(bgp["asn"]) if bgp.get("asn") else None, "status": lp.get("provisioningState")})
    if not links and row.get("bgp"):   # older sites without links keep BGP settings on the site
        b = row["bgp"]
        links.append({"name": row["name"], "bgp_peer_ip": b.get("bgpPeeringAddress"),
                      "asn": int(b["asn"]) if b.get("asn") else None, "status": None})
    return {"name": row["name"], "links": links}


def parse_learned_routes(payload: Any) -> list[dict]:
    """getLearnedRoutes result -> routes. A vWAN VPN gateway answers with one list per
    gateway instance ({"value": {"Instance0": [...], ...}}); a VNet gateway with one list.
    Both are accepted, and routes seen on several instances are kept once."""
    if payload is None:
        return []
    value = payload.get("value", payload) if isinstance(payload, dict) else payload
    groups = list(value.values()) if isinstance(value, dict) else [value]
    out, seen = [], set()
    for group in groups:
        if not isinstance(group, list):
            continue
        for r in group:
            if not isinstance(r, dict) or not r.get("network") or ":" in r["network"]:
                continue
            route = {"prefix": r["network"], "source_peer": r.get("sourcePeer"), "origin": r.get("origin"),
                     "as_path": r.get("asPath")}
            key = tuple(route.values())
            if key not in seen:
                seen.add(key)
                out.append(route)
    return out


# --- The collector ------------------------------------------------------------------------

class Collector:
    def __init__(self, arm: Arm, home_tenant: str, subscriptions: list[str] | None = None,
                 management_group: str | None = None, log: Callable[[str], None] | None = None,
                 workers: int = 8):
        self.arm, self.home = arm, home_tenant.lower()
        self.subscriptions = [s.lower() for s in subscriptions or []] or None
        self.management_group = management_group
        self.log = log or (lambda msg: print(msg, file=sys.stderr))
        self.workers = workers
        self.warnings: list[dict] = []

    def warn(self, area: str, target: str, message: str) -> None:
        self.warnings.append({"area": area, "target": target, "message": message})

    def _graph(self, query: str) -> list[dict]:
        return self.arm.graph(query, self.subscriptions, self.management_group)

    def _graph_optional(self, area: str, query: str) -> list[dict]:
        try:
            return self._graph(query)
        except ArmError as e:
            self.warn(area, "resource graph", str(e))
            return []

    def run(self) -> dict:
        self.log("Reading subscriptions and VNets (Resource Graph)...")
        sub_rows = self._graph_optional("subscriptions", Q_SUBSCRIPTIONS)
        sub_tenant = {r["subscriptionId"].lower(): (r.get("tenantId") or "").lower() or None for r in sub_rows}
        vnet_rows = self._graph(Q_VNETS)   # essential: without VNets there is nothing to report
        for r in vnet_rows:
            sub_tenant.setdefault(r["subscriptionId"].lower(), (r.get("tenantId") or "").lower() or None)
        home_subs = {s for s, t in sub_tenant.items() if t == self.home}
        self.log(f"  {len(vnet_rows)} VNets in {len({r['subscriptionId'].lower() for r in vnet_rows})} "
                 f"subscriptions ({len(home_subs)} readable subscriptions in the home tenant)")

        usages = self._usages(vnet_rows)
        vnets = [normalise_vnet(r, usages.get(r["id"].lower())) for r in vnet_rows]
        for v in vnets:
            if not v["address_prefixes"]:
                self.warn("vnets", v["name"], "no IPv4 address space (IPv6-only VNets aren't supported yet)")
        vnets = [v for v in vnets if v["address_prefixes"]]

        hubs = self._hubs()
        remote = self._remote_tenants(vnets, hubs, home_subs, sub_tenant)

        if self.warnings:
            self.log(f"  {len(self.warnings)} warning(s); the report lists them under VNH-COL-001")
        return {
            "format": FORMAT,
            "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "home_tenant": self.home,
            "subscriptions": [{"id": r["subscriptionId"].lower(), "name": r.get("name"), "state": r.get("state")}
                              for r in sub_rows if r["subscriptionId"].lower() in home_subs]
                             or [{"id": s} for s in sorted(home_subs)],
            "remote_tenants": remote,
            "vnets": vnets,
            "hubs": hubs,
            "collection": {
                "tool": f"vnethawk {__version__}",
                "scope": {"subscriptions": self.subscriptions, "management_group": self.management_group},
                "warnings": self.warnings,
            },
        }

    def _usages(self, vnet_rows: list[dict]) -> dict[str, dict]:
        if not vnet_rows:
            return {}
        self.log(f"Reading subnet usage ({len(vnet_rows)} VNets)...")

        def one(row: dict):
            try:
                return row["id"].lower(), parse_usages(self.arm.list_all(f"{row['id']}/usages?api-version={NETWORK_API}"))
            except ArmError as e:
                self.warn("usages", row["name"], str(e))
                return row["id"].lower(), None

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            return dict(pool.map(one, vnet_rows))

    def _hubs(self) -> list[dict]:
        hub_rows = self._graph_optional("hubs", Q_HUBS)
        if not hub_rows:
            return []
        self.log(f"Reading {len(hub_rows)} vWAN hub(s)...")
        gateways = {(r.get("hubId") or "").lower(): r for r in self._graph_optional("vpn-gateways", Q_VPN_GATEWAYS)}
        sites = {r["id"].lower(): r for r in self._graph_optional("vpn-sites", Q_VPN_SITES)}

        out = []
        for h in hub_rows:
            if not h.get("addressPrefix"):
                self.warn("hubs", h["name"], "hub has no address prefix; skipped")
                continue
            connections = []
            try:
                for c in self.arm.list_all(f"{h['id']}/hubVirtualNetworkConnections?api-version={NETWORK_API}"):
                    if (n := normalise_connection(c)) is not None:
                        connections.append(n)
            except ArmError as e:
                self.warn("hub-connections", h["name"], str(e))

            hub_sites, routes = [], []
            gw = gateways.get(h["id"].lower())
            if gw:
                for c in gw.get("connections") or []:
                    sid = _id(_props(c).get("remoteVpnSite"))
                    if sid and sid.lower() in sites:
                        hub_sites.append(normalise_site(sites[sid.lower()]))
                    elif sid:
                        self.warn("vpn-sites", name_of(sid), "connected to the hub's VPN gateway but not readable")
                self.log(f"  {h['name']}: asking the VPN gateway for BGP learned routes (async, can take a minute)...")
                try:
                    routes = parse_learned_routes(self.arm.action(
                        f"{gw['id']}/getLearnedRoutes?api-version={NETWORK_API}"))
                except ArmError as e:
                    hint = (f" Needs {LEARNED_ROUTES_ACTION} (see examples/role/vnethawk-reader-plus.json)."
                            if e.forbidden else "")
                    self.warn("learned-routes", gw["name"], f"{e}.{hint} Office ranges are missing for this hub.")
            self.log(f"  {h['name']}: {len(connections)} VNet connection(s), {len(hub_sites)} site(s), "
                     f"{len(routes)} learned route(s)")
            out.append({"id": h["id"], "name": h["name"], "address_prefix": h["addressPrefix"],
                        "location": h.get("location"), "connections": connections, "sites": hub_sites,
                        "learned_routes": routes})
        return out

    def _remote_tenants(self, vnets: list[dict], hubs: list[dict], home_subs: set[str],
                        sub_tenant: dict[str, str | None]) -> dict[str, str | None]:
        ids = {p["remote_vnet_id"] for v in vnets for p in v["peerings"]}
        ids |= {c["remote_vnet_id"] for h in hubs for c in h["connections"]}
        ids |= {v["id"] for v in vnets}
        subs = {subscription_of(i) for i in ids} - home_subs - {None}
        remote: dict[str, str | None] = {}
        unknown = sorted(s for s in subs if not sub_tenant.get(s))
        if unknown:
            self.log(f"Looking up the tenant of {len(unknown)} peer subscription(s)...")
        for s in sorted(subs):
            t = sub_tenant.get(s)
            if not t:
                try:
                    t = self.arm.tenant_of_subscription(s)
                except ArmError as e:
                    self.warn("tenants", s, str(e))
                if not t:
                    self.warn("tenants", s, "couldn't resolve the subscription's tenant")
            remote[s] = t
        return remote
