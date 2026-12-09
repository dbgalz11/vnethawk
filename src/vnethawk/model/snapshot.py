"""
Snapshot format v1: the contract between `collect` and everything after it.

`collect` turns Azure's many API shapes into this one plain JSON document. The model,
the checks and the report only ever read a snapshot. That is what makes the report
testable offline and lets a snapshot be re-reported without Azure access.

The full field list, with examples, is in docs/snapshot-format.md.

Resource IDs are lower-cased on load. ARM treats them as case-insensitive, and the same
VNet often shows up with different casing in a peering and in its own record.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import cidr as C

FORMAT = "vnethawk.snapshot/1"


class SnapshotError(ValueError):
    """The snapshot is unreadable or doesn't follow the format. Says where and why."""


def subscription_of(resource_id: str) -> str | None:
    parts = resource_id.strip("/").split("/")
    for i, p in enumerate(parts[:-1]):
        if p.lower() == "subscriptions":
            return parts[i + 1].lower()
    return None


def resource_group_of(resource_id: str) -> str | None:
    parts = resource_id.strip("/").split("/")
    for i, p in enumerate(parts[:-1]):
        if p.lower() == "resourcegroups":
            return parts[i + 1]
    return None


def name_of(resource_id: str) -> str:
    return resource_id.rstrip("/").rsplit("/", 1)[-1]


class _Obj:
    """Reads one JSON object; every error names the path inside the file."""

    def __init__(self, d: Any, where: str):
        if not isinstance(d, dict):
            raise SnapshotError(f"{where}: expected an object")
        self.d, self.where = d, where

    def _check(self, key: str, v: Any, typ: type) -> Any:
        if not isinstance(v, typ) or (typ is int and isinstance(v, bool)):
            raise SnapshotError(f"{self.where}.{key}: expected {typ.__name__}, got {type(v).__name__}")
        return v

    def req(self, key: str, typ: type = str) -> Any:
        if self.d.get(key) is None:
            raise SnapshotError(f"{self.where}: missing '{key}'")
        return self._check(key, self.d[key], typ)

    def opt(self, key: str, typ: type = str, default: Any = None) -> Any:
        v = self.d.get(key)
        return default if v is None else self._check(key, v, typ)

    def id(self, key: str) -> str:
        return self.req(key).lower()

    def cidr(self, key: str) -> str:
        try:
            return str(C.net(self.req(key)))
        except ValueError as e:
            raise SnapshotError(f"{self.where}.{key}: {e}") from None

    def cidrs(self, key: str, required: bool = False) -> tuple[str, ...]:
        raw = self.req(key, list) if required else self.opt(key, list, [])
        out = []
        for i, c in enumerate(raw):
            if not isinstance(c, str):
                raise SnapshotError(f"{self.where}.{key}[{i}]: expected a CIDR string")
            try:
                out.append(str(C.net(c)))
            except ValueError as e:
                raise SnapshotError(f"{self.where}.{key}[{i}]: {e}") from None
        return tuple(out)

    def objs(self, key: str, required: bool = False) -> list["_Obj"]:
        raw = self.req(key, list) if required else self.opt(key, list, [])
        return [_Obj(x, f"{self.where}.{key}[{i}]") for i, x in enumerate(raw)]


@dataclass(frozen=True)
class Subnet:
    name: str
    prefixes: tuple[str, ...]
    ips_used: int | None = None      # from VNet usages; None = not collected
    ips_usable: int | None = None    # Azure reserves 5 per subnet; gateway subnets report placeholders
    delegation: str | None = None
    nsg: str | None = None
    route_table: str | None = None

    @classmethod
    def parse(cls, o: _Obj) -> "Subnet":
        return cls(o.req("name"), o.cidrs("prefixes", required=True), o.opt("ips_used", int),
                   o.opt("ips_usable", int), o.opt("delegation"), o.opt("nsg"), o.opt("route_table"))


@dataclass(frozen=True)
class Peering:
    name: str
    remote_vnet_id: str
    state: str                                  # Connected | Disconnected | Initiated
    remote_address_prefixes: tuple[str, ...] = ()  # what Azure recorded for the remote side

    @property
    def connected(self) -> bool:
        return self.state.lower() == "connected"

    @classmethod
    def parse(cls, o: _Obj) -> "Peering":
        return cls(o.req("name"), o.id("remote_vnet_id"), o.req("state"), o.cidrs("remote_address_prefixes"))


@dataclass(frozen=True)
class VNet:
    id: str
    name: str
    subscription_id: str
    address_prefixes: tuple[str, ...]
    subnets: tuple[Subnet, ...] | None   # None = not collected; () = the VNet has no subnets
    peerings: tuple[Peering, ...] = ()
    resource_group: str | None = None
    location: str | None = None

    @classmethod
    def parse(cls, o: _Obj) -> "VNet":
        vid = o.id("id")
        sub = (o.opt("subscription_id") or subscription_of(vid) or "").lower()
        if not sub:
            raise SnapshotError(f"{o.where}: no subscription in '{vid}'")
        subnets = None if o.d.get("subnets") is None else tuple(Subnet.parse(s) for s in o.objs("subnets"))
        return cls(vid, o.req("name"), sub, o.cidrs("address_prefixes", required=True), subnets,
                   tuple(Peering.parse(p) for p in o.objs("peerings")),
                   o.opt("resource_group"), o.opt("location"))


@dataclass(frozen=True)
class StaticRoute:
    name: str
    prefixes: tuple[str, ...]
    next_hop: str | None = None

    @classmethod
    def parse(cls, o: _Obj) -> "StaticRoute":
        return cls(o.req("name"), o.cidrs("prefixes", required=True), o.opt("next_hop"))


@dataclass(frozen=True)
class HubConnection:
    name: str
    remote_vnet_id: str
    static_routes: tuple[StaticRoute, ...] = ()
    remote_address_prefixes: tuple[str, ...] = ()  # empty when the VNet is in a tenant we can't read

    @classmethod
    def parse(cls, o: _Obj) -> "HubConnection":
        return cls(o.req("name"), o.id("remote_vnet_id"),
                   tuple(StaticRoute.parse(r) for r in o.objs("static_routes")),
                   o.cidrs("remote_address_prefixes"))


@dataclass(frozen=True)
class SiteLink:
    name: str
    bgp_peer_ip: str | None = None
    asn: int | None = None
    status: str | None = None

    @classmethod
    def parse(cls, o: _Obj) -> "SiteLink":
        return cls(o.req("name"), o.opt("bgp_peer_ip"), o.opt("asn", int), o.opt("status"))


@dataclass(frozen=True)
class Site:
    name: str
    links: tuple[SiteLink, ...] = ()

    @classmethod
    def parse(cls, o: _Obj) -> "Site":
        return cls(o.req("name"), tuple(SiteLink.parse(x) for x in o.objs("links")))


@dataclass(frozen=True)
class LearnedRoute:
    prefix: str
    source_peer: str | None = None   # BGP peer the route came from
    origin: str | None = None        # EBgp = from a branch; Network = the hub's own / its VNets
    as_path: str | None = None

    @classmethod
    def parse(cls, o: _Obj) -> "LearnedRoute":
        return cls(o.cidr("prefix"), o.opt("source_peer"), o.opt("origin"), o.opt("as_path"))


@dataclass(frozen=True)
class Hub:
    id: str
    name: str
    address_prefix: str
    connections: tuple[HubConnection, ...] = ()
    sites: tuple[Site, ...] = ()
    learned_routes: tuple[LearnedRoute, ...] = ()
    location: str | None = None

    @classmethod
    def parse(cls, o: _Obj) -> "Hub":
        return cls(o.id("id"), o.req("name"), o.cidr("address_prefix"),
                   tuple(HubConnection.parse(c) for c in o.objs("connections")),
                   tuple(Site.parse(s) for s in o.objs("sites")),
                   tuple(LearnedRoute.parse(r) for r in o.objs("learned_routes")),
                   o.opt("location"))


@dataclass(frozen=True)
class Subscription:
    id: str
    name: str | None = None
    state: str | None = None


@dataclass(frozen=True)
class Snapshot:
    collected_at: str
    home_tenant: str
    subscriptions: tuple[Subscription, ...]
    remote_tenants: dict[str, str | None]   # subscription id -> tenant id, for peers we can't read
    vnets: tuple[VNet, ...]
    hubs: tuple[Hub, ...] = ()
    collection_warnings: tuple[dict, ...] = ()  # what `collect` couldn't read: {area, target, message}

    @classmethod
    def from_dict(cls, d: Any) -> "Snapshot":
        o = _Obj(d, "snapshot")
        fmt = o.req("format")
        if fmt != FORMAT:
            raise SnapshotError(f"snapshot.format is '{fmt}'; this version reads '{FORMAT}'")
        subs = tuple(Subscription(s.id("id"), s.opt("name"), s.opt("state")) for s in o.objs("subscriptions"))
        remote = {}
        for k, v in o.opt("remote_tenants", dict, {}).items():
            if v is not None and not isinstance(v, str):
                raise SnapshotError(f"snapshot.remote_tenants.{k}: expected a tenant id or null")
            remote[k.lower()] = v.lower() if v else None
        vnets = tuple(VNet.parse(v) for v in o.objs("vnets", required=True))
        seen: set[str] = set()
        for v in vnets:
            if v.id in seen:
                raise SnapshotError(f"snapshot.vnets: '{v.name}' appears twice ({v.id})")
            seen.add(v.id)
        warnings = []
        for w in _Obj(o.opt("collection", dict, {}), "snapshot.collection").objs("warnings"):
            warnings.append({"area": w.req("area"), "target": w.opt("target") or "", "message": w.req("message")})
        return cls(o.req("collected_at"), o.id("home_tenant"), subs, remote, vnets,
                   tuple(Hub.parse(h) for h in o.objs("hubs")), tuple(warnings))


def load_snapshot(path: str | Path) -> Snapshot:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise SnapshotError(f"{path}: not valid JSON ({e})") from None
    return Snapshot.from_dict(data)
