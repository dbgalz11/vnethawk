"""
A fake ARM for collector tests: answers the same URLs the real one does, with the
same awkward shapes (paging, 202 + polling, 429, 403, a 401 that names a tenant).

Everything is invented. Nothing here talks to the network.
"""

from __future__ import annotations

import json
import re

HOME = "11111111-1111-4111-8111-111111111111"
PARTNER = "55555555-5555-4555-8555-555555555555"
SUB = "aaaaaaaa-0000-4000-8000-000000000001"
PARTNER_SUB = "eeeeeeee-0000-4000-8000-000000000001"
TOKEN = "fake-token-value-never-printed"

RG = f"/subscriptions/{SUB}/resourceGroups/rg-net/providers/Microsoft.Network"
VNET_A = f"{RG}/virtualNetworks/vnet-a"
VNET_B = f"{RG}/virtualNetworks/vnet-b"
PARTNER_VNET = f"/subscriptions/{PARTNER_SUB}/resourceGroups/rg-p/providers/Microsoft.Network/virtualNetworks/vnet-p"
HUB = f"{RG}/virtualHubs/vhub-1"
GW = f"{RG}/vpnGateways/vpngw-1"
SITE = f"{RG}/vpnSites/site-1"
POLL = "https://management.azure.com/subscriptions/x/providers/Microsoft.Network/locations/westeurope/operationResults/op1"


def subnet(name, prefix, **props):
    return {"name": name, "id": f"{VNET_A}/subnets/{name}", "properties": {"addressPrefix": prefix, **props}}


SUBS = [{"subscriptionId": SUB, "name": "lab", "state": "Enabled", "tenantId": HOME}]

VNET_ROWS = [
    {"id": VNET_A, "name": "vnet-a", "subscriptionId": SUB, "resourceGroup": "rg-net", "location": "westeurope",
     "tenantId": HOME, "addressPrefixes": ["10.10.0.0/16", "fd00:db8::/48"],
     "subnets": [subnet("snet-app", "10.10.0.0/24",
                        delegations=[{"properties": {"serviceName": "Microsoft.Web/serverFarms"}}],
                        networkSecurityGroup={"id": f"{RG}/networkSecurityGroups/nsg-app"}),
                 subnet("GatewaySubnet", "10.10.255.0/27")],
     "peerings": [
         {"name": "a-to-b", "properties": {"remoteVirtualNetwork": {"id": VNET_B}, "peeringState": "Connected",
                                           "remoteAddressSpace": {"addressPrefixes": ["10.11.0.0/16"]}}},
         {"name": "a-to-partner", "properties": {
             "remoteVirtualNetwork": {"id": PARTNER_VNET}, "peeringState": "Connected",
             "remoteAddressSpace": {"addressPrefixes": ["172.20.0.0/24"]},                # stale
             "remoteVirtualNetworkAddressSpace": {"addressPrefixes": ["172.20.0.0/16"]}}},  # current
     ]},
    {"id": VNET_B, "name": "vnet-b", "subscriptionId": SUB, "resourceGroup": "rg-net", "location": "westeurope",
     "tenantId": HOME, "addressPrefixes": ["10.11.0.0/16"], "subnets": [],
     "peerings": [{"name": "b-to-a", "properties": {"remoteVirtualNetwork": {"id": VNET_A},
                                                    "peeringState": "Connected"}}]},
]

HUB_ROWS = [{"id": HUB, "name": "vhub-1", "location": "westeurope", "subscriptionId": SUB,
             "addressPrefix": "10.250.0.0/24"}]
GW_ROWS = [{"id": GW, "name": "vpngw-1", "hubId": HUB,
            "connections": [{"name": "c1", "properties": {"remoteVpnSite": {"id": SITE}}}]}]
SITE_ROWS = [{"id": SITE, "name": "site-1", "links": [
    {"name": "link-1", "properties": {"bgpProperties": {"asn": 65010, "bgpPeeringAddress": "192.168.50.1"},
                                      "provisioningState": "Succeeded"}}]}]

ROUTES = [
    {"network": "10.250.0.0/24", "sourcePeer": "10.250.0.12", "origin": "Network", "asPath": ""},
    {"network": "10.10.0.0/16", "sourcePeer": "10.250.0.12", "origin": "Network", "asPath": ""},
    {"network": "192.168.50.0/24", "sourcePeer": "192.168.50.1", "origin": "EBgp", "asPath": "65010"},
    {"network": "fd00:1::/64", "sourcePeer": "192.168.50.1", "origin": "EBgp", "asPath": "65010"},
]


def _r(status, body=None, **headers):
    raw = json.dumps(body).encode() if body is not None else b""
    return status, {k.replace("_", "-").lower(): str(v) for k, v in headers.items()}, raw


class FakeArm:
    """Callable transport. Flip the attributes to make parts of the estate misbehave."""

    def __init__(self):
        self.calls: list[tuple[str, str, dict]] = []
        self.throttle_first_graph = True
        self.usages_forbidden = {"vnet-b"}
        self.learned_routes_status = 202
        self.vnet_graph_status = 200
        self._polls = 0

    def __call__(self, method, url, headers, body, timeout):
        self.calls.append((method, url, dict(headers)))
        path = url.split("?")[0]
        q = json.loads(body)["query"] if body and "ResourceGraph" in url else ""

        if "ResourceGraph" in url:
            if self.throttle_first_graph:
                self.throttle_first_graph = False
                return _r(429, {"error": {"code": "RateLimiting", "message": "slow down"}}, retry_after=1)
            if "resourcecontainers" in q:
                return _r(200, {"data": SUBS})
            if "virtualnetworks" in q:
                if self.vnet_graph_status != 200:
                    return _r(self.vnet_graph_status, {"error": {"code": "AuthorizationFailed", "message": "no"}})
                skip = json.loads(body)["options"].get("$skipToken")
                if skip is None:   # page 1 of 2
                    return _r(200, {"data": VNET_ROWS[:1], "$skipToken": "page2"})
                return _r(200, {"data": VNET_ROWS[1:]})
            if "virtualhubs" in q:
                return _r(200, {"data": HUB_ROWS})
            if "vpngateways" in q:
                return _r(200, {"data": GW_ROWS})
            if "vpnsites" in q:
                return _r(200, {"data": SITE_ROWS})
            return _r(400, {"error": {"code": "BadQuery", "message": q}})

        m = re.search(r"virtualNetworks/([^/]+)/usages$", path)
        if m:
            if m.group(1) in self.usages_forbidden:
                return _r(403, {"error": {"code": "AuthorizationFailed",
                                          "message": "no usages/read (Request ID abc)"}})
            return _r(200, {"value": [
                {"id": f"{VNET_A}/subnets/snet-app", "currentValue": 12, "limit": 251},
                {"id": f"{VNET_A}/subnets/GatewaySubnet", "currentValue": -1, "limit": -1},
            ]})

        if path.endswith("hubVirtualNetworkConnections"):
            if "page=2" in url:
                return _r(200, {"value": [{"name": "conn-b", "properties": {"remoteVirtualNetwork": {"id": VNET_B}}}]})
            return _r(200, {"value": [{"name": "conn-a", "properties": {
                "remoteVirtualNetwork": {"id": VNET_A},
                "routingConfiguration": {"vnetRoutes": {"staticRoutes": [
                    {"name": "to-spokes", "addressPrefixes": ["10.12.0.0/16"], "nextHopIpAddress": "10.10.0.4"}]}}}}],
                "nextLink": f"https://management.azure.com{HUB}/hubVirtualNetworkConnections?page=2"})

        if path.endswith("getLearnedRoutes") and method == "POST":
            if self.learned_routes_status == 403:
                return _r(403, {"error": {"code": "AuthorizationFailed", "message": "no getLearnedRoutes"}})
            return _r(202, None, location=POLL, retry_after=2)
        if url == POLL:
            self._polls += 1
            if self._polls < 2:
                return _r(202, None, location=POLL)
            return _r(200, {"value": {"Instance0": ROUTES, "Instance1": ROUTES[:2]}})

        if path == f"https://management.azure.com/subscriptions/{PARTNER_SUB}":
            return _r(401, {"error": {"code": "AuthenticationFailed"}}, www_authenticate=(
                f'Bearer authorization_uri="https://login.microsoftonline.com/{PARTNER}", error="invalid_token"'))

        return _r(404, {"error": {"code": "NotFound", "message": url}})


class FakeTokens:
    tenant = HOME

    def __init__(self):
        self.calls = 0

    def token(self):
        self.calls += 1
        return TOKEN

    def account(self):
        return {"user": "someone@example.com", "tenant": HOME, "tenant_name": "Example Lab", "subscription": "lab"}
