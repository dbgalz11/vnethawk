"""
--redact: make a report you can share without naming anything.

What gets replaced: resource names (VNets, subnets, hubs, sites, connections, routes,
peerings, NSGs, route tables), resource groups, subscription names, resource IDs,
subscription and tenant IDs, e-mail
addresses, and any of those inside free text (ARM error messages, details, warnings).

What stays: IP addresses and prefixes (they're the point of the report), pool and
reserved-range labels from your own config, severities, check text, Azure regions.

Each value becomes a token like `vnet-3fa2c1d0`. The same value always gets the same
token inside one report, so the structure still reads ("these two VNets overlap").
Tokens come from a keyed hash with a random key made fresh for every run and then
thrown away: two reports of the same tenant don't share tokens, and nobody can
confirm a guessed name by hashing it.

IP masking is not offered yet: hiding addresses while keeping overlaps and alignment
intact needs a prefix-preserving permutation (Crypto-PAn style). Planned for v2.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import os
import re
from typing import Any

GUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b")
RESOURCE_ID = re.compile(r"/subscriptions/[^\s'\",)]+", re.IGNORECASE)

# Keys whose string value is a name, and the token prefix it gets.
NAME_KEYS = {"name": "name", "owner": "name", "vnet": "vnet", "remote": "vnet", "peered_to": "vnet",
             "hub": "hub", "connection": "conn", "route": "route", "subnet": "snet", "peering": "peer",
             "nsg": "nsg", "route_table": "rt", "subscription": "sub", "subscription_name": "sub",
             "resource_group": "rg"}
ID_KEYS = {"id", "owner_id", "vnet_id", "remote_vnet_id", "hub_id"}
TENANT_KEYS = {"tenant", "home_tenant"}
FREE_TEXT_KEYS = {"message", "detail", "seen_via", "target"}
# Lists of plain strings that are names or IDs.
NAME_LISTS = {"sites": "site", "connections": "conn", "targets": "name", "vnets": "vnet",
              "default_route_from": "site", "peers": "id", "hub_connected": "id"}
# Report sections that only hold config labels or catalogue text: left alone.
KEEP_TOP = {"format", "generated_by", "summary", "pools", "components", "collected_at"}


class Redactor:
    def __init__(self, key: bytes | None = None):
        self._key = key or os.urandom(32)
        self.tokens: dict[str, str] = {}   # original (lower-cased) -> token

    def token(self, value: str, kind: str) -> str:
        if not value:
            return value
        k = value.lower()
        if k not in self.tokens:
            digest = hmac.new(self._key, k.encode(), hashlib.sha256).hexdigest()[:8]
            self.tokens[k] = f"{kind}-{digest}"
        return self.tokens[k]

    def _id(self, value: str) -> str:
        if value.startswith("reserved:"):
            return value
        return self.token(value, "id")

    def free_text(self, text: str) -> str:
        # Known names first, longest first, so "vnet-app-prod-2" isn't half-replaced by "vnet-app-prod".
        for original in sorted(self.tokens, key=len, reverse=True):
            if len(original) >= 3:
                text = re.sub(rf"(?<![\w.-]){re.escape(original)}(?![\w.-])", self.tokens[original], text,
                              flags=re.IGNORECASE)
        text = RESOURCE_ID.sub(lambda m: self._id(m.group(0).lower()), text)
        text = EMAIL.sub(lambda m: self.token(m.group(0), "user"), text)
        return GUID.sub(lambda m: self.token(m.group(0), "guid"), text)

    # --- walking the report -------------------------------------------------------------

    def _seed(self, report: dict) -> None:
        """Give the main objects readable prefixes before the generic walk names them."""
        for v in report.get("vnets", []):
            self.token(v["name"], "vnet")
            for s in v.get("subnets") or []:
                self.token(s["name"], "snet")
            if v.get("subscription_id"):
                self.token(v["subscription_id"], "sub")
            for k, kind in (("subscription_name", "sub"), ("resource_group", "rg")):
                if v.get(k):
                    self.token(v[k], kind)
        for h in report.get("hubs", []):
            self.token(h["name"], "hub")
            for s in h.get("sites", []):
                self.token(s, "site")
        for a in report.get("allocations", []):
            if a["kind"] == "branch":
                self.token(a["owner"], "site")
            if a.get("resource_group"):
                self.token(a["resource_group"], "rg")

    def _walk(self, node: Any, key: str | None = None) -> Any:
        if isinstance(node, dict):
            reserved = node.get("kind") == "reserved"
            out = {}
            for k, v in node.items():
                if reserved and k in ("owner", "owner_id"):
                    out[k] = v
                else:
                    out[k] = self._walk(v, k)
            return out
        if isinstance(node, list):
            if key in NAME_LISTS and all(isinstance(x, str) for x in node):
                kind = NAME_LISTS[key]
                return [self._id(x) if kind == "id" else self.token(x, kind) for x in node]
            return [self._walk(x, key if key == "warnings" else None) for x in node]
        if not isinstance(node, str):
            return node
        if key in NAME_KEYS:
            return self.token(node, NAME_KEYS[key])
        if key in ID_KEYS:
            return self._id(node)
        if key in TENANT_KEYS:
            return self.token(node, "tenant")
        if key == "subscription_id":
            return self.token(node, "sub")
        return node

    def redact(self, report: dict) -> dict:
        r = copy.deepcopy(report)
        self._seed(r)
        out = {}
        for k, v in r.items():
            if k in KEEP_TOP:
                out[k] = v
            elif k == "findings":
                out[k] = [{**f, "items": self._walk(f["items"])} for f in v]
            elif k == "config":
                out[k] = "vnethawk.toml" if v else v
            else:
                out[k] = self._walk(v, k)
        # Free text last, once every name has a token.
        return self._free(out)

    def _free(self, node: Any, key: str | None = None) -> Any:
        if isinstance(node, dict):
            return {k: (v if k in KEEP_TOP and key is None else self._free(v, k)) for k, v in node.items()}
        if isinstance(node, list):
            return [self._free(x, key) for x in node]
        if isinstance(node, str) and (key in FREE_TEXT_KEYS or key == "warnings"):
            return self.free_text(node)
        return node


def redact(report: dict) -> dict:
    out = Redactor().redact(report)
    out["redacted"] = True
    return out
