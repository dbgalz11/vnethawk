"""Snapshot and config loading: bad input fails early, and says where."""

import copy
import importlib.util
import json
import unittest
from pathlib import Path

from vnethawk.model.config import ConfigError, load_config, parse_config
from vnethawk.model.snapshot import Snapshot, SnapshotError, load_snapshot

DEMO = Path(__file__).resolve().parent.parent / "examples" / "demo"


def demo_dict():
    with open(DEMO / "snapshot.json", encoding="utf-8") as f:
        return json.load(f)


class TestSnapshot(unittest.TestCase):
    def test_demo_loads(self):
        s = load_snapshot(DEMO / "snapshot.json")
        self.assertEqual(len(s.vnets), 10)
        self.assertEqual(len(s.hubs), 1)

    def test_demo_snapshot_matches_its_generator(self):
        spec = importlib.util.spec_from_file_location("make_demo", DEMO / "make_demo.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual((DEMO / "snapshot.json").read_text(encoding="utf-8"), mod.render(),
                         "snapshot.json is stale: run python examples/demo/make_demo.py")

    def test_ids_are_lowercased(self):
        d = demo_dict()
        d["vnets"][0]["id"] = d["vnets"][0]["id"].upper()
        s = Snapshot.from_dict(d)
        self.assertEqual(s.vnets[0].id, s.vnets[0].id.lower())

    def test_wrong_format_is_refused(self):
        d = demo_dict()
        d["format"] = "vnethawk.snapshot/2"
        with self.assertRaisesRegex(SnapshotError, "reads 'vnethawk.snapshot/1'"):
            Snapshot.from_dict(d)

    def test_errors_name_the_path(self):
        d = demo_dict()
        d["vnets"][2]["subnets"][1]["prefixes"] = ["10.43.1.0/33"]
        with self.assertRaisesRegex(SnapshotError, r"snapshot\.vnets\[2\]\.subnets\[1\]\.prefixes\[0\]"):
            Snapshot.from_dict(d)
        d = demo_dict()
        del d["vnets"][0]["name"]
        with self.assertRaisesRegex(SnapshotError, r"snapshot\.vnets\[0\]: missing 'name'"):
            Snapshot.from_dict(d)

    def test_duplicate_vnet_is_refused(self):
        d = demo_dict()
        d["vnets"].append(copy.deepcopy(d["vnets"][0]))
        with self.assertRaisesRegex(SnapshotError, "appears twice"):
            Snapshot.from_dict(d)

    def test_subnets_null_means_not_collected(self):
        d = demo_dict()
        d["vnets"][0]["subnets"] = None
        d["vnets"][1]["subnets"] = []
        s = Snapshot.from_dict(d)
        self.assertIsNone(s.vnets[0].subnets)
        self.assertEqual(s.vnets[1].subnets, ())


class TestConfig(unittest.TestCase):
    def test_demo_config_loads(self):
        c = load_config(DEMO / "vnethawk.toml")
        self.assertEqual([p.name for p in c.pools], ["Corporate", "Isolated", "Branches", "All of 10/8"])
        self.assertEqual(c.reserved[1].review, "2027-06-30")  # TOML date -> ISO string

    def test_no_config_is_empty(self):
        c = load_config(None)
        self.assertEqual((c.pools, c.reserved), ((), ()))

    def test_pool_must_start_on_its_boundary(self):
        with self.assertRaisesRegex(ConfigError, "Did you mean 10.40.0.0/13"):
            parse_config({"pool": [{"name": "x", "cidr": "10.41.0.0/13"}]})

    def test_bad_address_is_a_config_error_not_a_crash(self):
        for bad in ("10.0.0.300/8", "10.0.0.0/40", "office"):
            with self.subTest(bad), self.assertRaisesRegex(ConfigError, "is not a valid network"):
                parse_config({"pool": [{"name": "x", "cidr": bad}]})

    def test_allocate_pools_must_not_overlap(self):
        with self.assertRaisesRegex(ConfigError, "overlap"):
            parse_config({"pool": [{"name": "a", "cidr": "10.0.0.0/8"}, {"name": "b", "cidr": "10.1.0.0/16"}]})
        parse_config({"pool": [{"name": "a", "cidr": "10.0.0.0/8", "allocate": False},
                               {"name": "b", "cidr": "10.1.0.0/16"}]})

    def test_typos_are_caught(self):
        with self.assertRaisesRegex(ConfigError, "unknown section"):
            parse_config({"pools": []})
        with self.assertRaisesRegex(ConfigError, "unknown key"):
            parse_config({"pool": [{"name": "a", "cidr": "10.0.0.0/8", "alocate": True}]})

    def test_tenant_cannot_be_both(self):
        with self.assertRaisesRegex(ConfigError, "both included and excluded"):
            parse_config({"tenants": {"include": ["T1"], "exclude": ["t1"]}})

    def test_tenant_status(self):
        c = parse_config({"tenants": {"include": ["A"], "exclude": ["B"]}})
        self.assertEqual([c.tenant_status(t, "h") for t in ("h", "a", "b", "c", None)],
                         ["home", "included", "excluded", "unclassified", "unknown"])


if __name__ == "__main__":
    unittest.main()
