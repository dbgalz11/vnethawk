# Snapshot format v1

`"format": "vnethawk.snapshot/1"`

The snapshot is the contract between `vnethawk collect` and everything after it. `collect` turns Azure's API responses into this one plain JSON shape. The model, the checks and the report only ever read a snapshot, so:

- a snapshot can be re-reported offline, with a different config, without Azure access
- the tests run against a snapshot (the [demo tenant](../examples/demo/snapshot.json))
- you can hand-write one to model a network that doesn't exist yet

Resource IDs are compared case-insensitively (VNetHawk lower-cases them on load). CIDRs are IPv4 only in v1.

> A real snapshot describes a real network. It's git-ignored by default (`*.snapshot.json`); treat it like any other internal network diagram.

## Top level

| Field | Type | Required | Meaning |
|---|---|---|---|
| `format` | string | yes | Always `vnethawk.snapshot/1`. Other values are refused. |
| `collected_at` | string | yes | ISO 8601 UTC time of collection |
| `home_tenant` | string | yes | Tenant ID the scan ran in |
| `subscriptions` | list | no | Subscriptions that were read: `{id, name, state}`. Their VNets belong to the home tenant. |
| `remote_tenants` | object | no | `subscription id → tenant id` (or `null` if unknown) for peers in subscriptions we couldn't read. Used to classify them as included / excluded / unclassified. |
| `vnets` | list | yes | VNets that were read. See below. |
| `hubs` | list | no | vWAN hubs. See below. |
| `collection` | object | no | How the snapshot was made: `tool`, `scope`, and `warnings[]` (`area`, `target`, `message`) for anything that couldn't be read. Warnings become finding `VNH-COL-001`. |

## `vnets[]`

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | ARM resource ID |
| `name` | string | yes | |
| `subscription_id` | string | no | Taken from `id` when absent |
| `resource_group`, `location` | string | no | |
| `address_prefixes` | list of CIDR | yes | The VNet's address space |
| `subnets` | list or `null` | no | `null` or absent = not collected. `[]` = the VNet really has no subnets (check `VNH-CLN-002`). |
| `peerings` | list | no | |

`subnets[]`: `name`, `prefixes` (list of CIDR, required), `ips_used`, `ips_usable` (from the VNet *usages* API; gateway subnets report negative placeholder values, which VNetHawk treats as unknown), `delegation`, `nsg`, `route_table`.

`peerings[]`:

| Field | Meaning |
|---|---|
| `name` | |
| `remote_vnet_id` | ARM ID of the other side |
| `state` | `Connected`, `Disconnected` or `Initiated`. Only `Connected` peerings are edges in the routing graph. |
| `remote_address_prefixes` | The remote address space Azure recorded on the peering. This is how VNetHawk learns the ranges of VNets in other tenants. |

## `hubs[]`

| Field | Meaning |
|---|---|
| `id`, `name`, `location` | |
| `address_prefix` | The hub's own range (required). Not a VNet, so VNet queries never show it. |
| `connections[]` | Hub VNet connections: `name`, `remote_vnet_id`, `remote_address_prefixes` (empty when the VNet is in a tenant we can't read), `static_routes[]` (`name`, `prefixes`, `next_hop`) |
| `sites[]` | VPN sites: `name`, `links[]` (`name`, `bgp_peer_ip`, `asn`, `status`) |
| `learned_routes[]` | From the hub VPN gateway's `getLearnedRoutes`: `prefix`, `source_peer`, `origin`, `as_path` |

How learned routes are used:

- **`origin` = `EBgp` from a site's `bgp_peer_ip`** → that site's office range. Only covering routes are kept (`10.80.4.0/24` inside `10.80.0.0/16` adds nothing). A default route `0.0.0.0/0` is noted, not counted as space.
- **`origin` = `Network`** → routes the hub originates itself: its range, its connected VNets and its static routes. A `Network` route nothing else explains belongs to a hub-connected VNet we couldn't read. With exactly one such VNet on the hub, the range is assigned to it and marked *inferred*.

## Minimal example

```json
{
  "format": "vnethawk.snapshot/1",
  "collected_at": "2026-12-01T08:00:00Z",
  "home_tenant": "11111111-1111-4111-8111-111111111111",
  "subscriptions": [{ "id": "aaaaaaaa-0000-4000-8000-000000000001", "name": "sandbox" }],
  "vnets": [
    {
      "id": "/subscriptions/aaaaaaaa-0000-4000-8000-000000000001/resourceGroups/rg-lab/providers/Microsoft.Network/virtualNetworks/vnet-lab",
      "name": "vnet-lab",
      "address_prefixes": ["10.200.0.0/24"],
      "subnets": [{ "name": "default", "prefixes": ["10.200.0.0/26"], "ips_used": 2, "ips_usable": 59 }]
    }
  ]
}
```

## Versioning

A change that breaks existing readers bumps the version (`/2`). Adding an optional field doesn't.
