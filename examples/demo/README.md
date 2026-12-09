# Demo tenant: Larkspur Logistics

A **fictional** company and network, invented for tests, screenshots and trying VNetHawk without Azure access. Every name, ID and range is made up; IDs are visibly fake (`1111…`, `aaaa…`).

```bash
python -m vnethawk report --snapshot examples/demo/snapshot.json \
  --config examples/demo/vnethawk.toml --format json
```

| File | What it is |
|---|---|
| `make_demo.py` | Generates `snapshot.json`. Edit this, not the JSON; the tests fail if they drift apart. |
| `snapshot.json` | The snapshot, as `vnethawk collect` would write it |
| `vnethawk.toml` | Example config: pools, reserved ranges, tenants. A good starting point for your own. |

## The estate

```
                       site-lisbon   site-porto   site-madrid   (Site-to-Site, BGP)
                             \           |           /
                              vhub-weu 10.40.255.0/24  ── vnet-avd-weu 10.44.0.0/20
                                     |               \
                                     |                vnet-erp-sister (sister tenant, range inferred)
                              vnet-hub-weu 10.40.0.0/22 (firewall)
                             /       |        \
            vnet-app-prod 10.41/16   |   vnet-app-dev 10.42/16
                 |          vnet-data-prod 10.43.0.0/20
     vnet-partner-shared         |
     (partner tenant)       vnet-vendor-integration (vendor tenant: excluded)

  Islands: vnet-legacy-crm 10.0/16 · vnet-poc-ml 10.0/16 · vnet-old-mgmt 10.41/16
           vnet-empty-test 10.250.0.0/24 · vnet-dr-test 10.47.10.0/24
```

## What it's seeded with

| Check | Why it fires |
|---|---|
| `VNH-OVL-001` | site-madrid advertises 10.42.128.0/20, inside vnet-app-dev, in the same routing domain |
| `VNH-OVL-002` | vnet-old-mgmt (island) reuses 10.41.0.0/16 from vnet-app-prod |
| `VNH-OVL-003` | vnet-legacy-crm and vnet-poc-ml are both 10.0.0.0/16, both islands |
| `VNH-OVL-004` | site-porto advertises the summary 10.44.0.0/18, which covers vnet-avd-weu (10.44.0.0/20). Not a conflict: Azure routes by the most specific prefix |
| `VNH-ADR-001` | site-madrid advertises 11.20.0.0/16, a public range |
| `VNH-ADR-002` | 10.0.0.0/16 is the AKS default service CIDR |
| `VNH-ADR-003` | vnet-dr-test sits inside the reserved DR range 10.47.0.0/16 |
| `VNH-RTE-001` | vnet-data-prod is behind the transit VNet, but no hub static route covers it |
| `VNH-RTE-002` | static route `to-retired` points at 10.46.0.0/20, which nothing owns |
| `VNH-TEN-001` | the partner tenant isn't in `[tenants]` |
| `VNH-CLN-001` | vnet-old-mgmt still has a Disconnected peering to a deleted hub |
| `VNH-CLN-002` | vnet-empty-test has no subnets |
| `VNH-CAP-001` | snet-aks-nodes is at 85% (GatewaySubnet's `-1` placeholders correctly don't fire) |
| `VNH-COL-001` | the snapshot records that vnet-poc-ml's subnet usage couldn't be read (403) |

Also on purpose: a covered office route (10.80.4.0/24) that must be dropped, a default route from site-lisbon that must not count as space, and a vendor peering that must vanish from the model.
