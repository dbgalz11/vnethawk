"""Every check in the catalogue, against the demo tenant it was seeded into."""

import unittest

from vnethawk.checks.catalogue import CATALOGUE, SEVERITIES, run_checks

from test_model import demo_model


class TestCatalogue(unittest.TestCase):
    def test_ids_are_unique_and_well_formed(self):
        ids = [c.id for c in CATALOGUE]
        self.assertEqual(len(ids), len(set(ids)))
        for c in CATALOGUE:
            self.assertRegex(c.id, r"^VNH-[A-Z]{3}-\d{3}$")
            self.assertIn(c.severity, SEVERITIES)
            self.assertTrue(c.description and c.remediation, c.id)


class TestChecksOnDemo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = {f.id: f for f in run_checks(demo_model())}

    def items(self, check_id):
        self.assertIn(check_id, self.f, f"{check_id} did not fire on the demo tenant")
        return self.f[check_id].items

    def test_every_check_fires(self):
        self.assertEqual(set(self.f), {c.id for c in CATALOGUE})

    def test_findings_sorted_by_severity(self):
        order = [SEVERITIES.index(f.severity) for f in run_checks(demo_model())]
        self.assertEqual(order, sorted(order))

    def owners(self, item):
        return sorted(m["owner"] for m in item["members"])

    def test_ovl_001_conflict_inside_the_domain(self):
        (item,) = self.items("VNH-OVL-001")
        self.assertEqual(self.owners(item), ["site-madrid", "vnet-app-dev"])
        self.assertEqual(item["overlap"], ["10.42.128.0/20"])

    def test_ovl_002_island_reuses_connected_space(self):
        (item,) = self.items("VNH-OVL-002")
        self.assertEqual(self.owners(item), ["vnet-app-prod", "vnet-old-mgmt"])

    def test_ovl_003_isolated_duplicates(self):
        (item,) = self.items("VNH-OVL-003")
        self.assertEqual(self.owners(item), ["vnet-legacy-crm", "vnet-poc-ml"])

    def test_ovl_004_summary_over_a_vnet_is_not_a_conflict(self):
        (item,) = self.items("VNH-OVL-004")
        self.assertEqual(self.owners(item), ["site-porto", "vnet-avd-weu"])
        for cid in ("VNH-OVL-001", "VNH-OVL-002", "VNH-OVL-003"):
            for it in self.f[cid].items:
                self.assertNotIn("site-porto", self.owners(it))

    def test_same_size_or_narrower_office_route_is_still_high(self):
        """Only a strictly wider office route is a summary. vnet-app-dev (10.42.0.0/16) with an
        office route of exactly 10.42.0.0/16 must stay VNH-OVL-001."""
        import json
        from vnethawk.model.build import build_model
        from vnethawk.model.config import load_config
        from vnethawk.model.snapshot import Snapshot
        from test_model import DEMO
        snap = json.loads((DEMO / "snapshot.json").read_text(encoding="utf-8"))
        snap["hubs"][0]["learned_routes"].append(
            {"prefix": "10.42.0.0/16", "source_peer": "10.81.0.1", "origin": "EBgp", "as_path": "65102"})
        f = {x.id: x for x in run_checks(build_model(Snapshot.from_dict(snap), load_config(DEMO / "vnethawk.toml")))}
        owners = {m["owner"] for it in f["VNH-OVL-001"].items for m in it["members"]}
        self.assertIn("site-porto", owners)
        self.assertNotIn("vnet-app-dev", {m["owner"] for it in f["VNH-OVL-004"].items for m in it["members"]})

    def test_reserved_ranges_are_not_overlaps(self):
        for cid in ("VNH-OVL-001", "VNH-OVL-002", "VNH-OVL-003", "VNH-OVL-004"):
            for item in self.f[cid].items:
                self.assertNotIn("reserved", {m["kind"] for m in item["members"]})

    def test_adr(self):
        self.assertEqual([i["cidr"] for i in self.items("VNH-ADR-001")], ["11.20.0.0/16"])
        self.assertEqual(sorted(i["owner"] for i in self.items("VNH-ADR-002")), ["vnet-legacy-crm", "vnet-poc-ml"])
        (r,) = self.items("VNH-ADR-003")
        self.assertEqual((r["owner"], r["reserved_name"]), ("vnet-dr-test", "DR region"))

    def test_rte(self):
        (r,) = self.items("VNH-RTE-001")
        self.assertEqual((r["vnet"], r["peered_to"]), ("vnet-data-prod", "vnet-hub-weu"))
        (r,) = self.items("VNH-RTE-002")
        self.assertEqual(r["prefix"], "10.46.0.0/20")

    def test_unclassified_tenant(self):
        (t,) = self.items("VNH-TEN-001")
        self.assertEqual(t["vnets"], ["vnet-partner-shared"])

    def test_cleanup(self):
        self.assertEqual([i["vnet"] for i in self.items("VNH-CLN-001")], ["vnet-old-mgmt"])
        self.assertEqual([i["vnet"] for i in self.items("VNH-CLN-002")], ["vnet-empty-test"])

    def test_capacity_ignores_gateway_placeholders(self):
        (c,) = self.items("VNH-CAP-001")
        self.assertEqual((c["subnet"], c["used_pct"]), ("snet-aks-nodes", 85.4))


if __name__ == "__main__":
    unittest.main()
