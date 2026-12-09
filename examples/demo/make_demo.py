"""
Generate the demo snapshot for "Larkspur Logistics", a company that doesn't exist.

Every name, ID and range here is invented. IDs are visibly fake (1111…, aaaa…) so
nobody mistakes them for a real tenant. The estate is seeded so that every check in
the catalogue fires at least once; the comment on each item says which.

    python examples/demo/make_demo.py      # rewrites examples/demo/snapshot.json

The tests check that snapshot.json matches this script, so edit here, not there.
"""

from __future__ import annotations

import json
from pathlib import Path

HOME_TENANT = "11111111-1111-4111-8111-111111111111"
PARTNER_TENANT = "22222222-2222-4222-8222-222222222222"   # not in config -> unclassified (TEN-001)
VENDOR_TENANT = "33333333-3333-4333-8333-333333333333"    # excluded in config: must vanish
SISTER_TENANT = "44444444-4444-4444-8444-444444444444"    # included in config

SUB_CONN = "aaaaaaaa-0000-4000-8000-000000000001"
SUB_PROD = "aaaaaaaa-0000-4000-8000-000000000002"
SUB_DEV = "aaaaaaaa-0000-4000-8000-000000000003"
SUB_SANDBOX = "aaaaaaaa-0000-4000-8000-000000000004"
SUB_PARTNER = "bbbbbbbb-0000-4000-8000-000000000001"
SUB_VENDOR = "cccccccc-0000-4000-8000-000000000001"
SUB_SISTER = "dddddddd-0000-4000-8000-000000000001"

REGION = "westeurope"


def vnet_id(sub: str, rg: str, name: str) -> str:
    return f"/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Network/virtualNetworks/{name}"


def subnet(name, prefix, used=None, usable=None, **extra):
    return {"name": name, "prefixes": [prefix], "ips_used": used, "ips_usable": usable, **extra}


def peering(name, remote_id, remote_prefixes, state="Connected"):
    return {"name": name, "remote_vnet_id": remote_id, "state": state, "remote_address_prefixes": remote_prefixes}


def vnet(sub, rg, name, prefixes, subnets, peerings=()):
    return {"id": vnet_id(sub, rg, name), "name": name, "subscription_id": sub, "resource_group": rg,
            "location": REGION, "address_prefixes": prefixes, "subnets": subnets, "peerings": list(peerings)}


HUB_WEU = vnet_id(SUB_CONN, "rg-connectivity", "vnet-hub-weu")
APP_PROD = vnet_id(SUB_PROD, "rg-app-prod", "vnet-app-prod")
DATA_PROD = vnet_id(SUB_PROD, "rg-data-prod", "vnet-data-prod")
APP_DEV = vnet_id(SUB_DEV, "rg-app-dev", "vnet-app-dev")
AVD = vnet_id(SUB_PROD, "rg-avd", "vnet-avd-weu")
OLD_HUB = vnet_id(SUB_CONN, "rg-connectivity-old", "vnet-old-hub")           # deleted
PARTNER = vnet_id(SUB_PARTNER, "rg-shared", "vnet-partner-shared")
VENDOR = vnet_id(SUB_VENDOR, "rg-integration", "vnet-vendor-integration")
SISTER = vnet_id(SUB_SISTER, "rg-erp", "vnet-erp-sister")
VHUB = f"/subscriptions/{SUB_CONN}/resourceGroups/rg-connectivity/providers/Microsoft.Network/virtualHubs/vhub-weu"


def build() -> dict:
    vnets = [
        # Transit VNet behind the vWAN hub, with the firewall the static routes point at.
        vnet(SUB_CONN, "rg-connectivity", "vnet-hub-weu", ["10.40.0.0/22"], [
            subnet("AzureFirewallSubnet", "10.40.0.0/26", 4, 59),
            subnet("GatewaySubnet", "10.40.1.0/27", -1, -1),          # placeholder usage: must not trip CAP-001
            subnet("snet-dns", "10.40.2.0/28", 2, 11),
        ], [
            peering("to-app-prod", APP_PROD, ["10.41.0.0/16"]),
            peering("to-data-prod", DATA_PROD, ["10.43.0.0/20"]),
            peering("to-app-dev", APP_DEV, ["10.42.0.0/16"]),
        ]),
        vnet(SUB_PROD, "rg-app-prod", "vnet-app-prod", ["10.41.0.0/16"], [
            subnet("snet-aks-nodes", "10.41.0.0/22", 870, 1019),       # 85% -> CAP-001
            subnet("snet-app", "10.41.4.0/24", 40, 251),
            subnet("snet-pe", "10.41.5.0/26", 12, 59),
        ], [
            peering("to-hub-weu", HUB_WEU, ["10.40.0.0/22"]),
            peering("to-partner-shared", PARTNER, ["172.31.0.0/16"]),  # unclassified tenant -> TEN-001
        ]),
        vnet(SUB_PROD, "rg-data-prod", "vnet-data-prod", ["10.43.0.0/20"], [   # no static route -> RTE-001
            subnet("snet-sql", "10.43.0.0/24", 6, 251),
            subnet("snet-pe", "10.43.1.0/26", 9, 59),
        ], [
            peering("to-hub-weu", HUB_WEU, ["10.40.0.0/22"]),
            peering("to-vendor-integration", VENDOR, ["192.168.200.0/24"]),  # excluded tenant: must vanish
        ]),
        vnet(SUB_DEV, "rg-app-dev", "vnet-app-dev", ["10.42.0.0/16"], [   # site-madrid reuses part -> OVL-001
            subnet("snet-app", "10.42.0.0/24", 18, 251),
            subnet("snet-aks", "10.42.16.0/22", 120, 1019),
        ], [
            peering("to-hub-weu", HUB_WEU, ["10.40.0.0/22"]),
        ]),
        vnet(SUB_PROD, "rg-avd", "vnet-avd-weu", ["10.44.0.0/20"], [      # connected to the vWAN hub directly
            subnet("snet-hosts", "10.44.0.0/22", 300, 1019),
        ]),
        # Islands: no peerings, no hub.
        vnet(SUB_SANDBOX, "rg-legacy-crm", "vnet-legacy-crm", ["10.0.0.0/16"], [   # OVL-003 + ADR-002
            subnet("default", "10.0.0.0/24", 3, 251),
        ]),
        vnet(SUB_SANDBOX, "rg-poc-ml", "vnet-poc-ml", ["10.0.0.0/16"], [           # OVL-003 + ADR-002
            subnet("default", "10.0.0.0/24"),                                      # usage unreadable -> COL-001
        ]),
        vnet(SUB_CONN, "rg-mgmt-old", "vnet-old-mgmt", ["10.41.0.0/16"], [         # same as app-prod -> OVL-002
            subnet("snet-jump", "10.41.0.0/27", 1, 27),
        ], [
            peering("to-old-hub", OLD_HUB, ["10.30.0.0/16"], state="Disconnected"),  # CLN-001
        ]),
        vnet(SUB_SANDBOX, "rg-test", "vnet-empty-test", ["10.250.0.0/24"], []),    # CLN-002
        vnet(SUB_SANDBOX, "rg-dr-test", "vnet-dr-test", ["10.47.10.0/24"], [       # inside reserved -> ADR-003
            subnet("snet-test", "10.47.10.0/26", 2, 59),
        ]),
    ]

    gw = "10.40.255.12"   # the hub's VPN gateway instance: origin of its own (Network) routes
    learned = [
        # What the hub itself originates: its range, its VNets, and static routes.
        {"prefix": "10.40.255.0/24", "source_peer": gw, "origin": "Network", "as_path": ""},
        {"prefix": "10.40.0.0/22", "source_peer": gw, "origin": "Network", "as_path": ""},
        {"prefix": "10.41.0.0/16", "source_peer": gw, "origin": "Network", "as_path": ""},
        {"prefix": "10.42.0.0/16", "source_peer": gw, "origin": "Network", "as_path": ""},
        {"prefix": "10.44.0.0/20", "source_peer": gw, "origin": "Network", "as_path": ""},
        {"prefix": "10.45.0.0/20", "source_peer": gw, "origin": "Network", "as_path": ""},   # the sister VNet
        {"prefix": "10.46.0.0/20", "source_peer": gw, "origin": "Network", "as_path": ""},
        # What the offices advertise over Site-to-Site BGP.
        {"prefix": "10.80.0.0/16", "source_peer": "10.80.0.1", "origin": "EBgp", "as_path": "65101"},
        {"prefix": "10.80.4.0/24", "source_peer": "10.80.0.1", "origin": "EBgp", "as_path": "65101"},  # covered
        {"prefix": "192.168.10.0/24", "source_peer": "10.80.0.1", "origin": "EBgp", "as_path": "65101"},
        {"prefix": "0.0.0.0/0", "source_peer": "10.80.0.1", "origin": "EBgp", "as_path": "65101"},   # dropped
        {"prefix": "10.81.0.0/16", "source_peer": "10.81.0.1", "origin": "EBgp", "as_path": "65102"},
        {"prefix": "10.44.0.0/18", "source_peer": "10.81.0.1", "origin": "EBgp", "as_path": "65102"},  # OVL-004
        {"prefix": "11.20.0.0/16", "source_peer": "11.20.0.1", "origin": "EBgp", "as_path": "65103"},  # ADR-001
        {"prefix": "10.42.128.0/20", "source_peer": "11.20.0.1", "origin": "EBgp", "as_path": "65103"},  # OVL-001
    ]

    hub = {
        "id": VHUB, "name": "vhub-weu", "address_prefix": "10.40.255.0/24", "location": REGION,
        "connections": [
            {"name": "conn-hub-weu", "remote_vnet_id": HUB_WEU, "remote_address_prefixes": ["10.40.0.0/22"],
             "static_routes": [
                 {"name": "to-app-prod", "prefixes": ["10.41.0.0/16"], "next_hop": "10.40.0.4"},
                 {"name": "to-app-dev", "prefixes": ["10.42.0.0/16"], "next_hop": "10.40.0.4"},
                 {"name": "to-retired", "prefixes": ["10.46.0.0/20"], "next_hop": "10.40.0.4"},  # RTE-002
             ]},
            {"name": "conn-avd-weu", "remote_vnet_id": AVD, "remote_address_prefixes": ["10.44.0.0/20"],
             "static_routes": []},
            # Another tenant: we can't read the VNet, and the connection doesn't record its space.
            {"name": "conn-erp-sister", "remote_vnet_id": SISTER, "remote_address_prefixes": [],
             "static_routes": []},
        ],
        "sites": [
            {"name": "site-lisbon", "links": [{"name": "link-1", "bgp_peer_ip": "10.80.0.1", "asn": 65101,
                                               "status": "Connected"}]},
            {"name": "site-porto", "links": [{"name": "link-1", "bgp_peer_ip": "10.81.0.1", "asn": 65102,
                                              "status": "Connected"}]},
            {"name": "site-madrid", "links": [{"name": "link-1", "bgp_peer_ip": "11.20.0.1", "asn": 65103,
                                               "status": "Connected"}]},
        ],
        "learned_routes": learned,
    }

    return {
        "format": "vnethawk.snapshot/1",
        "collected_at": "2026-12-01T08:00:00Z",
        "home_tenant": HOME_TENANT,
        "subscriptions": [
            {"id": SUB_CONN, "name": "larkspur-connectivity", "state": "Enabled"},
            {"id": SUB_PROD, "name": "larkspur-prod", "state": "Enabled"},
            {"id": SUB_DEV, "name": "larkspur-dev", "state": "Enabled"},
            {"id": SUB_SANDBOX, "name": "larkspur-sandbox", "state": "Enabled"},
        ],
        "remote_tenants": {SUB_PARTNER: PARTNER_TENANT, SUB_VENDOR: VENDOR_TENANT, SUB_SISTER: SISTER_TENANT},
        "vnets": vnets,
        "hubs": [hub],
        "collection": {
            "tool": "examples/demo/make_demo.py",
            "warnings": [{"area": "usages", "target": "vnet-poc-ml",
                          "message": "403 AuthorizationFailed: the client does not have authorization to "
                                     "perform action 'Microsoft.Network/virtualNetworks/usages/read'"}],
        },
    }


def render() -> str:
    return json.dumps(build(), indent=2) + "\n"


if __name__ == "__main__":
    out = Path(__file__).with_name("snapshot.json")
    out.write_text(render(), encoding="utf-8")
    print(f"wrote {out}")
