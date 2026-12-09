"""HTML report safety and redaction. The page itself is checked by eye; these check the guarantees."""

import base64
import copy
import hashlib
import json
import re
import unittest
from importlib.resources import files

from vnethawk.checks.catalogue import run_checks
from vnethawk.model.build import build_model
from vnethawk.model.config import load_config
from vnethawk.model.snapshot import Snapshot, load_snapshot
from vnethawk.report import html_report
from vnethawk.report.json_report import render
from vnethawk.report.redact import redact

from test_model import DEMO, demo_model


def demo_report():
    m = demo_model()
    return render(m, run_checks(m))


def embedded(page):
    m = re.search(r'<script type="application/json" id="vnethawk-data">(.*?)</script>', page, re.S)
    return json.loads(m.group(1))


class TestHtml(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report()
        cls.page = html_report.render(cls.report)

    def test_data_round_trips(self):
        self.assertEqual(embedded(self.page), self.report)

    def test_csp_pins_the_exact_script_and_style(self):
        csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', self.page).group(1)
        self.assertIn("default-src 'none'", csp)
        script = re.search(r"<script>(.*?)</script>", self.page, re.S).group(1)
        style = re.search(r"<style>(.*?)</style>", self.page, re.S).group(1)
        for body in (script, style):
            digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
            self.assertIn(f"'sha256-{digest}'", csp)
        self.assertNotIn("unsafe-inline", csp)

    def test_no_external_resources(self):
        self.assertIsNone(re.search(r'(src|href)="(https?:)?//', self.page))

    def test_hostile_names_cannot_break_out(self):
        evil = "</script><img src=x onerror=alert(1)><!--"
        snap = json.loads((DEMO / "snapshot.json").read_text(encoding="utf-8"))
        snap["vnets"][0]["name"] = evil
        m = build_model(Snapshot.from_dict(snap), load_config(DEMO / "vnethawk.toml"))
        page = html_report.render(render(m, run_checks(m)))
        self.assertNotIn("<img src=x", page)
        self.assertEqual(page.count("</script>"), 2)          # only our own two blocks
        self.assertIn(evil, json.dumps(embedded(page)))       # the name survives, as data

    def test_script_never_builds_html_from_strings(self):
        js = files("vnethawk.report").joinpath("report.js").read_text(encoding="utf-8")
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            self.assertNotIn(sink, js)


class TestRedaction(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = demo_report()
        cls.red = redact(cls.report)
        cls.text = json.dumps(cls.red)
        cls.snap = load_snapshot(DEMO / "snapshot.json")

    def originals(self):
        s = self.snap
        names = {v.name for v in s.vnets} | {sub.name for v in s.vnets for sub in v.subnets or ()}
        names |= {h.name for h in s.hubs} | {x.name for h in s.hubs for x in h.sites}
        names |= {c.name for h in s.hubs for c in h.connections} | {p.name for v in s.vnets for p in v.peerings}
        names |= {"vnet-partner-shared", "vnet-erp-sister", "vnet-vendor-integration", "vnet-old-hub"}
        names -= {"default", "link-1"}  # too generic to search for as a leak
        ids = {s.home_tenant} | set(s.remote_tenants) | {t for t in s.remote_tenants.values() if t}
        ids |= {sub.id for sub in s.subscriptions}
        names |= {sub.name for sub in s.subscriptions if sub.name}
        names |= {v.id.split("/")[4] for v in s.vnets} | {h.id.split("/")[4] for h in s.hubs}   # resource groups
        return names, ids

    def test_no_name_or_id_survives(self):
        names, ids = self.originals()
        low = self.text.lower()
        leaks = sorted(x for x in names | ids if x.lower() in low)
        self.assertEqual(leaks, [])

    def test_structure_and_addresses_survive(self):
        self.assertEqual(len(self.red["allocations"]), len(self.report["allocations"]))
        self.assertEqual([a["cidr"] for a in self.red["allocations"]], [a["cidr"] for a in self.report["allocations"]])
        self.assertEqual([f["id"] for f in self.red["findings"]], [f["id"] for f in self.report["findings"]])
        self.assertEqual(self.red["pools"], self.report["pools"])           # config labels kept
        self.assertTrue(self.red["redacted"])

    def test_same_name_same_token(self):
        (ovl,) = [f for f in self.red["findings"] if f["id"] == "VNH-OVL-001"]
        app_dev_token = ovl["items"][0]["members"][0]["owner"]
        self.assertTrue(app_dev_token.startswith("vnet-"))
        self.assertIn(app_dev_token, [v["name"] for v in self.red["vnets"]])

    def test_reserved_labels_are_kept(self):
        owners = {a["owner"] for a in self.red["allocations"] if a["kind"] == "reserved"}
        self.assertEqual(owners, {"vWAN block", "DR region"})

    def test_tokens_differ_between_runs(self):
        a, b = redact(self.report), redact(self.report)
        self.assertNotEqual(a["vnets"][0]["name"], b["vnets"][0]["name"])

    def test_original_is_untouched(self):
        before = copy.deepcopy(self.report)
        redact(self.report)
        self.assertEqual(self.report, before)


class TestTabs(unittest.TestCase):
    def test_every_tab_has_its_own_section(self):
        page = html_report.render(demo_report())
        tabs = re.findall(r'<nav class="tabs".*?</nav>', page, re.S)[0]
        targets = re.findall(r'href="#(\w+)"', tabs)
        sections = re.findall(r'<section id="(\w+)"', page)
        self.assertEqual(targets, sections)
        self.assertEqual(targets[0], "overview")


class TestWhereThingsLive(unittest.TestCase):
    """VNet names repeat across subscriptions: every VNet carries its subscription and
    resource group. Office ranges live in neither, and are tagged by kind instead."""

    @classmethod
    def setUpClass(cls):
        cls.report = demo_report()
        cls.vnets = {v["name"]: v for v in cls.report["vnets"]}

    def test_vnet_has_subscription_name_and_resource_group(self):
        v = self.vnets["vnet-app-dev"]
        self.assertEqual((v["subscription_name"], v["resource_group"]), ("larkspur-dev", "rg-app-dev"))

    def test_external_vnet_keeps_its_id_and_resource_group(self):
        v = self.vnets["vnet-partner-shared"]
        self.assertIsNone(v["subscription_name"])                  # not readable, so no name
        self.assertTrue(v["subscription_id"])
        self.assertEqual(v["resource_group"], "rg-shared")

    def test_allocations(self):
        by_kind = {}
        for a in self.report["allocations"]:
            by_kind.setdefault(a["kind"], []).append(a)
        self.assertTrue(all(a["subscription"] and a["resource_group"] for a in by_kind["hub"]))
        self.assertTrue(all(a["subscription"] is None and a["resource_group"] is None
                            for a in by_kind["branch"] + by_kind["reserved"]))
        crm = next(a for a in by_kind["vnet"] if a["owner"] == "vnet-legacy-crm")
        self.assertEqual((crm["subscription"], crm["resource_group"]), ("larkspur-sandbox", "rg-legacy-crm"))

    def test_finding_members_say_where(self):
        (ovl,) = [f for f in self.report["findings"] if f["id"] == "VNH-OVL-001"]
        members = {m["owner"]: m for m in ovl["items"][0]["members"]}
        self.assertEqual(members["vnet-app-dev"]["resource_group"], "rg-app-dev")
        self.assertEqual(members["site-madrid"]["kind"], "branch")


class TestHubRouterRoutes(unittest.TestCase):
    """The VPN gateway also hears routes from the hub's own router (addresses inside the hub's
    range). Those are Azure's side, not offices. Demo hub: 10.40.255.0/24; site-lisbon is AS 65101."""

    @classmethod
    def setUpClass(cls):
        snap = json.loads((DEMO / "snapshot.json").read_text(encoding="utf-8"))
        router = lambda prefix, path: {"prefix": prefix, "source_peer": "10.40.255.68", "origin": "EBgp", "as_path": path}
        snap["hubs"][0]["learned_routes"] += [
            router("10.41.0.0/16", "65515"),              # a readable VNet, echoed: explained, dropped
            router("192.168.0.0/16", "65515-65520"),      # Azure side, owned by nothing we can read
            router("10.80.0.0/16", "65515-65101"),        # site-lisbon's route, echoed back: duplicate
            router("10.90.0.0/16", "65515-65101"),        # site-lisbon, but only seen via the hub
            router("10.95.0.0/16", "12076-65009"),        # on-premises over ExpressRoute
            router("0.0.0.0/0", "65515"),                 # default route: never an allocation
        ]
        m = build_model(Snapshot.from_dict(snap), load_config(DEMO / "vnethawk.toml"))
        cls.m = m
        cls.by_cidr = {a.cidr: a for a in m.allocations}

    def test_no_bgp_peer_owner_for_the_hub_router(self):
        self.assertFalse(any(a.owner == "BGP peer 10.40.255.68" for a in self.m.allocations))

    def test_azure_side_route_is_not_an_office(self):
        a = self.by_cidr["192.168.0.0/16"]
        self.assertEqual((a.kind, a.inferred), ("vnet", True))
        self.assertIn("Azure's side", a.detail)

    def test_readable_vnet_echo_adds_nothing(self):
        self.assertEqual([a.kind for a in self.m.allocations if a.cidr == "10.41.0.0/16"], ["vnet", "vnet"])  # app-prod + old-mgmt

    def test_office_routes_via_the_hub(self):
        self.assertEqual([a.owner for a in self.m.allocations if a.cidr == "10.80.0.0/16"], ["site-lisbon"])
        self.assertEqual((self.by_cidr["10.90.0.0/16"].kind, self.by_cidr["10.90.0.0/16"].owner), ("branch", "site-lisbon"))

    def test_expressroute_is_on_premises(self):
        a = self.by_cidr["10.95.0.0/16"]
        self.assertEqual(a.kind, "branch")
        self.assertTrue(a.owner.startswith("ExpressRoute via"))

    def test_counted_and_explained(self):
        self.assertTrue(any("hub's own router" in w for w in self.m.warnings))
        self.assertNotIn("0.0.0.0/0", self.by_cidr)


class TestSameDomainFreeSpace(unittest.TestCase):
    def test_office_range_inside_a_vnet_is_not_free(self):
        m = demo_model()
        app_dev = next(v for v in m.vnets.values() if v.name == "vnet-app-dev")
        (pf,) = app_dev.prefix_free
        self.assertEqual([b["owner"] for b in pf["blocked_by"]], ["site-madrid"])
        self.assertNotIn("10.42.128.0/20", pf["free_blocks"])
        self.assertFalse(any(b.startswith("10.42.13") for b in pf["free_blocks"]))

    def test_office_summary_over_a_whole_vnet_does_not_block(self):
        """An office advertising 10.32.0.0/11 covers vnet-app-dev (10.42.0.0/16) entirely. Azure
        prefers the VNet's own range, so the VNet must not look full."""
        snap = json.loads((DEMO / "snapshot.json").read_text(encoding="utf-8"))
        hub = snap["hubs"][0]
        lisbon = next(r for r in hub["learned_routes"] if r["prefix"] == "10.80.0.0/16")
        hub["learned_routes"].append({**lisbon, "prefix": "10.32.0.0/11"})
        m = build_model(Snapshot.from_dict(snap), load_config(DEMO / "vnethawk.toml"))
        app_dev = next(v for v in m.vnets.values() if v.name == "vnet-app-dev")
        (pf,) = app_dev.prefix_free
        self.assertEqual([c["cidr"] for c in pf["covered_by"]], ["10.32.0.0/11"])
        self.assertNotIn("10.32.0.0/11", [b["cidr"] for b in pf["blocked_by"]])
        self.assertGreater(pf["free"], 50_000)
        self.assertEqual([b["owner"] for b in pf["blocked_by"]], ["site-madrid"])   # the narrower one still blocks

    def test_standalone_overlap_does_not_block(self):
        m = demo_model()
        app_prod = next(v for v in m.vnets.values() if v.name == "vnet-app-prod")
        self.assertEqual(app_prod.prefix_free[0]["blocked_by"], [])   # vnet-old-mgmt is standalone


if __name__ == "__main__":
    unittest.main()
