"""The model built from the demo tenant: allocations, routing domains, tenants, pools."""

import unittest
from pathlib import Path

from vnethawk.model.build import build_model
from vnethawk.model.config import load_config
from vnethawk.model.snapshot import load_snapshot

DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo"


def demo_model(config=True):
    return build_model(load_snapshot(DEMO / "snapshot.json"),
                       load_config(DEMO / "vnethawk.toml" if config else None))


def by_owner(m):
    out = {}
    for a in m.allocations:
        out.setdefault(a.owner, []).append(a)
    return out


class TestModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = demo_model()
        cls.owners = by_owner(cls.m)

    def vnet(self, name):
        return next(v for v in self.m.vnets.values() if v.name == name)

    def test_routing_domain(self):
        connected = {"vnet-hub-weu", "vnet-app-prod", "vnet-data-prod", "vnet-app-dev", "vnet-avd-weu",
                     "vnet-erp-sister", "vnet-partner-shared"}
        comps = {self.vnet(n).component for n in connected}
        self.assertEqual(len(comps), 1)
        self.assertTrue(self.m.networked(comps.pop()))
        for island in ("vnet-legacy-crm", "vnet-poc-ml", "vnet-old-mgmt", "vnet-empty-test", "vnet-dr-test"):
            self.assertFalse(self.m.networked(self.vnet(island).component), island)

    def test_disconnected_peering_is_not_an_edge(self):
        self.assertFalse(self.m.networked(self.vnet("vnet-old-mgmt").component))
        self.assertEqual([p["peering"] for p in self.m.stale_peerings], ["to-old-hub"])
        self.assertNotIn("vnet-old-hub", self.owners)  # a stale peering reserves nothing

    def test_excluded_tenant_vanishes(self):
        self.assertNotIn("vnet-vendor-integration", self.owners)
        self.assertEqual([e["name"] for e in self.m.excluded], ["vnet-vendor-integration"])
        self.assertFalse(any(a.cidr == "192.168.200.0/24" for a in self.m.allocations))

    def test_without_config_the_vendor_is_unclassified(self):
        m = demo_model(config=False)
        vendor = next(v for v in m.vnets.values() if v.name == "vnet-vendor-integration")
        self.assertEqual(vendor.tenant_status, "unclassified")

    def test_external_vnet_from_peering(self):
        p = self.vnet("vnet-partner-shared")
        self.assertTrue(p.external)
        self.assertEqual((p.prefixes, p.tenant_status), (["172.31.0.0/16"], "unclassified"))

    def test_sister_vnet_inferred_from_hub_routes(self):
        s = self.vnet("vnet-erp-sister")
        self.assertEqual((s.prefixes, s.inferred, s.tenant_status), (["10.45.0.0/20"], True, "included"))
        # 10.46.0.0/20 is also a hub route, but a static route explains it: not inferred as the sister's
        self.assertNotIn("10.46.0.0/20", s.prefixes)

    def test_hub_range_is_an_allocation(self):
        (hub,) = self.owners["vhub-weu"]
        self.assertEqual((hub.kind, hub.cidr), ("hub", "10.40.255.0/24"))

    def test_branch_ranges_keep_covering_routes_and_drop_default(self):
        lisbon = sorted(a.cidr for a in self.owners["site-lisbon"])
        self.assertEqual(lisbon, ["10.80.0.0/16", "192.168.10.0/24"])
        self.assertEqual(self.m.hubs[0]["default_route_from"], ["site-lisbon"])

    def test_pool_free_space(self):
        corp = next(p for p in self.m.pools if p.pool.name == "Corporate").to_dict()
        self.assertEqual(corp["largest_free"][0], "10.46.0.0/16")
        self.assertNotIn("10.47.0.0/16", corp["free_blocks"])  # reserved counts as used
        isolated = next(p for p in self.m.pools if p.pool.name == "Isolated").to_dict()
        self.assertEqual((isolated["used"], isolated["fits"]["/16"]["count"]), (0, 8))

    def test_free_space_inside_a_vnet(self):
        (pf,) = self.vnet("vnet-app-prod").prefix_free
        self.assertEqual(pf["prefix"], "10.41.0.0/16")
        self.assertEqual(pf["largest_free"][0], "10.41.128.0/17")
        self.assertIn("10.41.5.64/26", pf["free_blocks"])

    def test_suggested_pools_without_config(self):
        m = demo_model(config=False)
        self.assertTrue(all(p.pool.suggested for p in m.pools))
        self.assertEqual([str(p.pool.cidr) for p in m.pools], ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])

    def test_model_serialises(self):
        import json
        json.dumps(self.m.to_dict())


if __name__ == "__main__":
    unittest.main()
