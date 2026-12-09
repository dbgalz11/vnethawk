"""Collector, ARM client and auth, against a fake ARM. No network, no az."""

import no_azure  # noqa: F401  (first: no test may reach a real tenant)

import argparse
import contextlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import fake_arm as F
from vnethawk.checks.catalogue import run_checks
from vnethawk.collect.arm import Arm, ArmError
from vnethawk.collect.auth import AuthError, AzureCliToken, StdinToken
from vnethawk.collect.collector import Collector, parse_learned_routes
from vnethawk.model.build import build_model
from vnethawk.model.config import Config
from vnethawk.model.snapshot import Snapshot


def collect(fake=None):
    fake = fake or F.FakeArm()
    sleeps: list[float] = []
    clock = iter(range(0, 10_000, 1))
    arm = Arm(F.FakeTokens(), transport=fake, sleep=sleeps.append, clock=lambda: next(clock))
    c = Collector(arm, F.HOME, log=lambda msg: None, workers=2)
    return c.run(), fake, sleeps


class TestCollector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.snap, cls.fake, cls.sleeps = collect()
        cls.vnets = {v["name"]: v for v in cls.snap["vnets"]}

    def test_snapshot_is_valid_and_builds_a_model(self):
        s = Snapshot.from_dict(self.snap)
        m = build_model(s, Config())
        self.assertEqual(len(s.vnets), 2)
        run_checks(m)

    def test_resource_graph_paging(self):
        self.assertEqual(sorted(self.vnets), ["vnet-a", "vnet-b"])  # page 2 came via $skipToken

    def test_throttling_waits_for_retry_after(self):
        self.assertIn(1.0, self.sleeps)

    def test_ipv6_is_dropped(self):
        self.assertEqual(self.vnets["vnet-a"]["address_prefixes"], ["10.10.0.0/16"])
        self.assertNotIn("fd00:1::/64", [r["prefix"] for r in self.snap["hubs"][0]["learned_routes"]])

    def test_subnets_and_usage(self):
        app, gw = self.vnets["vnet-a"]["subnets"]
        self.assertEqual((app["ips_used"], app["ips_usable"]), (12, 251))
        self.assertEqual((app["delegation"], app["nsg"]), ("Microsoft.Web/serverFarms", "nsg-app"))
        self.assertEqual((gw["ips_used"], gw["ips_usable"]), (-1, -1))  # placeholder kept; model ignores it

    def test_peering_prefers_current_remote_space(self):
        p = next(p for p in self.vnets["vnet-a"]["peerings"] if p["name"] == "a-to-partner")
        self.assertEqual(p["remote_address_prefixes"], ["172.20.0.0/16"])

    def test_forbidden_usage_is_a_warning_not_a_crash(self):
        self.assertIn({"area": "usages", "target": "vnet-b",
                       "message": "403 AuthorizationFailed: no usages/read (Request ID abc)"},
                      self.snap["collection"]["warnings"])

    def test_hub_connections_follow_next_link(self):
        conns = self.snap["hubs"][0]["connections"]
        self.assertEqual([c["name"] for c in conns], ["conn-a", "conn-b"])
        self.assertEqual(conns[0]["static_routes"][0]["prefixes"], ["10.12.0.0/16"])

    def test_sites_come_from_the_gateway_connections(self):
        (site,) = self.snap["hubs"][0]["sites"]
        self.assertEqual(site["links"][0], {"name": "link-1", "bgp_peer_ip": "192.168.50.1", "asn": 65010,
                                            "status": "Succeeded"})

    def test_learned_routes_polled_and_deduplicated(self):
        routes = self.snap["hubs"][0]["learned_routes"]
        self.assertEqual(len(routes), 3)   # 4 + 2 duplicates across instances, minus IPv6
        polls = [c for c in self.fake.calls if c[1] == F.POLL]
        self.assertEqual(len(polls), 2)    # 202, then 200
        self.assertIn(2.0, self.sleeps)    # honoured Retry-After from the 202

    def test_partner_tenant_resolved_without_credentials(self):
        self.assertEqual(self.snap["remote_tenants"], {F.PARTNER_SUB: F.PARTNER})
        lookup = [c for c in self.fake.calls if F.PARTNER_SUB in c[1]]
        self.assertTrue(lookup)
        self.assertNotIn("Authorization", lookup[0][2])

    def test_token_never_lands_in_the_snapshot(self):
        self.assertNotIn(F.TOKEN, json.dumps(self.snap))
        authed = [c for c in self.fake.calls if "Authorization" in c[2]]
        self.assertTrue(all(c[2]["Authorization"] == f"Bearer {F.TOKEN}" for c in authed))


class TestDegradation(unittest.TestCase):
    def test_learned_routes_forbidden_names_the_permission(self):
        fake = F.FakeArm()
        fake.learned_routes_status = 403
        snap, _, _ = collect(fake)
        (w,) = [w for w in snap["collection"]["warnings"] if w["area"] == "learned-routes"]
        self.assertIn("vpnGateways/getLearnedRoutes/action", w["message"])
        self.assertEqual(len(snap["hubs"][0]["sites"]), 1)   # the rest of the hub is still there
        m = build_model(Snapshot.from_dict(snap), Config())
        self.assertIn("VNH-COL-001", {f.id for f in run_checks(m)})

    def test_no_vnets_access_is_fatal(self):
        fake = F.FakeArm()
        fake.vnet_graph_status = 403
        with self.assertRaises(ArmError):
            collect(fake)


class TestLearnedRouteShapes(unittest.TestCase):
    def test_vnet_gateway_list_shape(self):
        routes = parse_learned_routes({"value": [{"network": "10.0.0.0/8", "sourcePeer": "1.2.3.4", "origin": "EBgp"}]})
        self.assertEqual(routes[0]["prefix"], "10.0.0.0/8")

    def test_empty(self):
        self.assertEqual(parse_learned_routes(None), [])
        self.assertEqual(parse_learned_routes({"value": {}}), [])


def fake_run(stdout="", returncode=0, stderr=""):
    def run(cmd, **kw):
        run.cmd = cmd
        return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)
    return run


class TestAuth(unittest.TestCase):
    def test_az_missing(self):
        with self.assertRaisesRegex(AuthError, "isn't installed"):
            AzureCliToken(which=lambda _: None).token()

    def test_not_logged_in(self):
        run = fake_run(returncode=1, stderr="ERROR: Please run 'az login' to setup account.")
        with self.assertRaisesRegex(AuthError, "az login"):
            AzureCliToken(run=run, which=lambda _: "/bin/az").token()

    def test_token_cached_then_refreshed(self):
        now = [1000.0]
        run = fake_run(json.dumps({"accessToken": "t1", "expires_on": 1000 + 3600, "tenant": "ABC"}))
        calls = []
        def counting(cmd, **kw):
            calls.append(cmd)
            return run(cmd, **kw)
        src = AzureCliToken(run=counting, now=lambda: now[0], which=lambda _: "/bin/az")
        self.assertEqual((src.token(), src.token(), src.tenant), ("t1", "t1", "abc"))
        self.assertEqual(len(calls), 1)
        now[0] = 1000 + 3600 - 60   # inside the refresh margin
        src.token()
        self.assertEqual(len(calls), 2)
        self.assertIn("--resource", calls[0])

    def test_tenant_flag_is_passed(self):
        run = fake_run(json.dumps({"accessToken": "t", "expires_on": 9e9}))
        AzureCliToken(tenant="T1", run=run, which=lambda _: "/bin/az").token()
        self.assertEqual(run.cmd[run.cmd.index("--tenant") + 1], "T1")

    def test_token_not_in_repr(self):
        run = fake_run(json.dumps({"accessToken": "secret-ish", "expires_on": 9e9}))
        src = AzureCliToken(run=run, which=lambda _: "/bin/az")
        src.token()
        self.assertNotIn("secret-ish", repr(src._tok))


def fake_jwt(**claims):
    import base64
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return f"{enc({'alg': 'none'})}.{enc(claims)}.signature"


class Pipe(io.StringIO):
    def isatty(self):
        return False


class Tty(io.StringIO):
    def isatty(self):
        return True


class TestStdinToken(unittest.TestCase):
    NOW = 1_000_000.0
    GOOD = dict(aud="https://management.azure.com/", tid="ABCD", upn="someone@example.com", exp=NOW + 3600)

    def make(self, text, now=NOW):
        return StdinToken(stream=Pipe(text), now=lambda: now)

    def test_good_token(self):
        t = self.make(fake_jwt(**self.GOOD) + "\n")
        self.assertEqual((t.tenant, t.account()["user"]), ("abcd", "someone@example.com"))
        self.assertTrue(t.token().endswith(".signature"))

    def test_terminal_instead_of_pipe(self):
        with self.assertRaisesRegex(AuthError, "piped in"):
            StdinToken(stream=Tty(""))

    def test_empty_or_garbage(self):
        with self.assertRaisesRegex(AuthError, "got nothing"):
            self.make("")
        with self.assertRaisesRegex(AuthError, "doesn't look like an access token"):
            self.make("not-a-token")

    def test_wrong_audience(self):
        with self.assertRaisesRegex(AuthError, "not Azure Resource Manager"):
            self.make(fake_jwt(**{**self.GOOD, "aud": "https://graph.microsoft.com"}))

    def test_expired(self):
        with self.assertRaisesRegex(AuthError, "expired"):
            self.make(fake_jwt(**{**self.GOOD, "exp": self.NOW + 10}))

    def test_expiring_mid_scan(self):
        clock = [self.NOW]
        t = StdinToken(stream=Pipe(fake_jwt(**self.GOOD)), now=lambda: clock[0])
        clock[0] = self.NOW + 3600
        with self.assertRaisesRegex(AuthError, "during the scan"):
            t.token()

    def test_token_not_in_repr(self):
        t = self.make(fake_jwt(**self.GOOD))
        self.assertNotIn("signature", repr(t))


class TestScanCommand(unittest.TestCase):
    def test_scan_writes_snapshot_and_report(self):
        from vnethawk.cli import main
        fake = F.FakeArm()
        arm_factory = lambda tokens: Arm(tokens, transport=fake, sleep=lambda s: None)
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("vnethawk.collect.auth.AzureCliToken", lambda tenant=None: F.FakeTokens()), \
                mock.patch("vnethawk.collect.arm.Arm", arm_factory), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["scan", "--out", tmp])
            files = sorted(p.name for p in Path(tmp).iterdir())
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("report.html", files)   # html is the default
        self.assertTrue(any(f.endswith(".snapshot.json") for f in files))
        self.assertIn("someone@example.com", err.getvalue())   # who you're signed in as, shown first
        self.assertNotIn(F.TOKEN, out.getvalue() + err.getvalue())

    def test_scan_with_stdin_token(self):
        from vnethawk.cli import main
        fake = F.FakeArm()
        token = fake_jwt(aud="https://management.azure.com/", tid=F.HOME, upn="pipe@example.com", exp=9e9)
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("sys.stdin", Pipe(token)), \
                mock.patch("vnethawk.collect.arm.Arm", lambda tokens: Arm(tokens, transport=fake, sleep=lambda s: None)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["scan", "--auth", "stdin", "--out", tmp])
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn(f"Token from stdin: pipe@example.com  tenant: {F.HOME}\n", err.getvalue())
        self.assertNotIn("()", err.getvalue())   # a token carries no tenant name: no empty brackets
        sent = {c[2].get("Authorization") for c in fake.calls if "Authorization" in c[2]}
        self.assertEqual(sent, {f"Bearer {token}"})
        self.assertNotIn(token, out.getvalue() + err.getvalue())

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root can write anywhere")
    def test_unwritable_out_fails_before_reading_azure(self):
        from vnethawk.cli import main
        fake = F.FakeArm()
        token = fake_jwt(aud="https://management.azure.com/", tid=F.HOME, upn="pipe@example.com", exp=9e9)
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            locked = Path(tmp) / "locked"
            locked.mkdir(mode=0o500)
            try:
                with mock.patch("sys.stdin", Pipe(token)), \
                        mock.patch("vnethawk.collect.arm.Arm", lambda tokens: Arm(tokens, transport=fake, sleep=lambda s: None)), \
                        contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                    code = main(["scan", "--auth", "stdin", "--out", str(locked)])
            finally:
                locked.chmod(0o700)
        self.assertEqual(code, 1)
        self.assertIn("can't write to output folder", err.getvalue())
        self.assertEqual(fake.calls, [])
        self.assertNotIn("Traceback", err.getvalue())

    def test_scan_refuses_stdout_out(self):
        from vnethawk.cli import main
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = main(["scan", "--out", "-"])
        self.assertEqual(code, 1)
        self.assertIn("need a folder", err.getvalue())


if __name__ == "__main__":
    unittest.main()
