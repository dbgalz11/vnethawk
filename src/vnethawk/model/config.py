"""
vnethawk.toml: what Azure can't tell us.

Azure knows which ranges are *used*. Only you know:

- **pools**: the ranges you hand out from ("Corporate is 10.40.0.0/13"). Without
  a boundary there is no such thing as "free"; free is always free *within* something.
- **reserved**: ranges that look free but aren't (a block kept for a future region,
  a vWAN hub, a DR site).
- **tenants**: which foreign tenants are part of the picture. A peer in a sister
  company counts; a vendor's network you happen to peer with doesn't.

Every section is optional. With no config at all, pools are suggested from the
private blocks already in use, and every foreign tenant is "unclassified".
"""

from __future__ import annotations

import datetime as _dt
import ipaddress
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_TOP_KEYS = {"pool", "reserved", "tenants"}


class ConfigError(ValueError):
    """The config file is unreadable or invalid. Says where and why."""


@dataclass(frozen=True)
class Pool:
    name: str
    cidr: ipaddress.IPv4Network
    purpose: str = ""
    allocate: bool = True      # False = shown for overview only, never suggested for new VNets
    suggested: bool = False    # True = invented by VNetHawk because there was no config


@dataclass(frozen=True)
class Reserved:
    name: str
    cidr: ipaddress.IPv4Network
    reason: str = ""
    review: str | None = None  # a date to revisit the reservation, ISO format


@dataclass(frozen=True)
class Config:
    pools: tuple[Pool, ...] = ()
    reserved: tuple[Reserved, ...] = ()
    include_tenants: frozenset[str] = field(default_factory=frozenset)
    exclude_tenants: frozenset[str] = field(default_factory=frozenset)
    source: str | None = None

    def tenant_status(self, tenant: str | None, home: str) -> str:
        """home | included | excluded | unclassified | unknown (we couldn't tell the tenant)."""
        if tenant is None:
            return "unknown"
        tenant = tenant.lower()
        if tenant == home:
            return "home"
        if tenant in self.exclude_tenants:
            return "excluded"
        if tenant in self.include_tenants:
            return "included"
        return "unclassified"


def _cidr(value: Any, where: str) -> ipaddress.IPv4Network:
    if not isinstance(value, str):
        raise ConfigError(f"{where}: cidr must be a string like \"10.40.0.0/13\"")
    try:
        n = ipaddress.ip_network(value.strip())  # strict: a pool must start on its own boundary
    except ValueError:
        try:   # host bits set ("10.40.1.0/13") gets a hint; a bad address ("10.0.0.300/8") doesn't
            hint = f" Did you mean {ipaddress.ip_network(value.strip(), strict=False)}?"
        except ValueError:
            hint = ""
        raise ConfigError(f"{where}: '{value}' is not a valid network.{hint}") from None
    if n.version != 4:
        raise ConfigError(f"{where}: IPv6 is not supported yet")
    return n


def _table(entry: Any, where: str, allowed: set[str]) -> dict:
    if not isinstance(entry, dict):
        raise ConfigError(f"{where}: expected a table")
    unknown = set(entry) - allowed
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {sorted(unknown)}; allowed: {sorted(allowed)}")
    if not isinstance(entry.get("name"), str) or not entry["name"].strip():
        raise ConfigError(f"{where}: 'name' is required")
    return entry


def parse_config(data: dict, source: str | None = None) -> Config:
    unknown = set(data) - _TOP_KEYS
    if unknown:
        raise ConfigError(f"unknown section(s) {sorted(unknown)}; allowed: [[pool]], [[reserved]], [tenants]")

    pools = []
    for i, e in enumerate(data.get("pool", [])):
        where = f"pool[{i}]"
        e = _table(e, where, {"name", "cidr", "purpose", "allocate"})
        allocate = e.get("allocate", True)
        if not isinstance(allocate, bool):
            raise ConfigError(f"{where}.allocate: expected true or false")
        pools.append(Pool(e["name"], _cidr(e.get("cidr"), where), str(e.get("purpose", "")), allocate))

    names = [p.name for p in pools]
    if len(set(names)) != len(names):
        raise ConfigError("pool names must be unique")
    alloc = [p for p in pools if p.allocate]
    for i, a in enumerate(alloc):
        for b in alloc[i + 1:]:
            if a.cidr.overlaps(b.cidr):
                raise ConfigError(
                    f"pools '{a.name}' and '{b.name}' overlap, and both have allocate = true. "
                    "A new VNet must come from exactly one pool; set allocate = false on the overview one.")

    reserved = []
    for i, e in enumerate(data.get("reserved", [])):
        where = f"reserved[{i}]"
        e = _table(e, where, {"name", "cidr", "reason", "review"})
        review = e.get("review")
        if isinstance(review, _dt.date):
            review = review.isoformat()
        elif review is not None and not isinstance(review, str):
            raise ConfigError(f"{where}.review: expected a date like 2027-06-30")
        reserved.append(Reserved(e["name"], _cidr(e.get("cidr"), where), str(e.get("reason", "")), review))

    t = data.get("tenants", {})
    if not isinstance(t, dict) or set(t) - {"include", "exclude"}:
        raise ConfigError("[tenants] takes only 'include' and 'exclude' lists of tenant IDs")
    include, exclude = (frozenset(str(x).lower() for x in t.get(k, [])) for k in ("include", "exclude"))
    both = include & exclude
    if both:
        raise ConfigError(f"tenant(s) both included and excluded: {sorted(both)}")

    return Config(tuple(pools), tuple(reserved), include, exclude, source)


def load_config(path: str | Path | None) -> Config:
    if path is None:
        return Config()
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path}: not valid TOML ({e})") from None
    try:
        return parse_config(data, str(path))
    except ConfigError as e:
        raise ConfigError(f"{path}: {e}") from None
