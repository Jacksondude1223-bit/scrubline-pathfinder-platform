#!/usr/bin/env python3
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("bird_reconcile", Path(__file__).parents[1] / "scripts/bird-reconcile.py")
routing = importlib.util.module_from_spec(spec)
spec.loader.exec_module(routing)

CONFIG = {
    "local_as": 64520,
    "router_id": "192.0.2.52",
    "local_address": "192.0.2.52",
    "authorized_prefixes": ["203.0.113.0/24"],
    "upstreams": [{"address": "192.0.2.1", "asn": 64521, "maximum_prefixes": 1}],
}

class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.config = routing.settings(CONFIG)
        self.plan = {"announcements": [
            {"prefix": "203.0.113.10/32", "state": "announce"},
            {"prefix": "203.0.113.0/24", "state": "announce"},
        ]}
        self.tunnels = {"iproute2": ["ip link add scr-test type gre remote 198.51.100.2 local 198.51.100.1"]}
        self.links = [
            {"ifname": "up-test", "flags": ["UP"], "operstate": "UP", "addr_info": [{"family": "inet", "local": "192.0.2.52"}]},
            {"ifname": "scr-test", "flags": ["UP"], "operstate": "UP", "addr_info": []},
        ]
        self.routes = [{"dst": "203.0.113.10", "dev": "scr-test"}]
        self.sessions = {"sessions": [{"id": "test-client", "peer_ip": "10.0.0.2", "peer_as": 64512, "prefixes": ["203.0.113.0/24"]}]}
        self.paths = {"10.0.0.2": {"dev": "scr-test"}}

    def render(self, inline=True):
        return routing.render(self.config, self.plan, self.sessions, self.tunnels, self.routes, self.links, self.paths, inline)

    def test_advertisement_requires_protected_forwarding(self):
        text, status = self.render()
        self.assertEqual(status["advertised_aggregates"], ["203.0.113.0/24"])
        self.assertIn("if net = 0.0.0.0/0 then accept; reject;", text)
        self.assertIn("route 203.0.113.0/24 blackhole;", text)
        self.assertEqual(status["customer_sessions"], 1)
        self.routes = []
        text, status = self.render()
        self.assertEqual(status["advertised_aggregates"], [])
        self.assertNotIn("route 203.0.113.0/24 blackhole;", text)

    def test_pre_routed_service_can_originate_owned_aggregate(self):
        self.plan = {"announcements": []}
        self.tunnels["tunnels"] = [{"local": "203.0.113.2", "prefixes": ["203.0.113.10/32"]}]
        self.assertEqual(self.render()[1]["advertised_aggregates"], ["203.0.113.0/24"])
        self.plan = {"announcements": [{"prefix": "203.0.113.10/32", "state": "withdraw"}]}
        self.assertEqual(self.render()[1]["advertised_aggregates"], [])

    def test_filter_worker_failure_withdraws(self):
        text, status = self.render(False)
        self.assertEqual(status["advertised_aggregates"], [])
        self.assertEqual(status["customer_sessions"], 0)
        self.assertNotIn("route 203.0.113.0/24 blackhole;", text)

    def test_withdrawal_and_unmanaged_egress(self):
        self.plan["announcements"][0]["state"] = "withdraw"
        self.assertEqual(self.render()[1]["advertised_aggregates"], [])
        self.plan["announcements"][0]["state"] = "announce"
        self.routes[0]["dev"] = "up-test"
        self.assertEqual(self.render()[1]["advertised_aggregates"], [])

    def test_client_session_requires_tunnel(self):
        self.paths["10.0.0.2"]["dev"] = "up-test"
        self.assertEqual(self.render()[1]["customer_sessions"], 0)

    def test_default_export_and_invalid_auth_rejected(self):
        config = dict(CONFIG, authorized_prefixes=["0.0.0.0/0"])
        with self.assertRaises(ValueError):
            routing.settings(config)
        self.sessions["sessions"][0]["password"] = 'unsafe";'
        with self.assertRaises(ValueError):
            self.render()

    def test_public_bgp_peer_uses_protected_delivery(self):
        self.paths["10.0.0.2"]["dev"] = "up-test"
        self.tunnels["tunnels"] = [{"id": "test", "interface": "scr-test", "prefixes": ["203.0.113.0/24"]}]
        text, status = self.render()
        self.assertEqual(status["customer_sessions"], 1)
        self.assertIn('route 10.0.0.2/32 via "scr-test";', text)
        self.assertIn("igp table customer_", text)

    def test_session_names_do_not_collide(self):
        self.assertNotEqual(routing.protocol_name("client-a"), routing.protocol_name("client_a"))

    def test_native_parser(self):
        binary = os.environ.get("BIRD_TEST_BINARY")
        if not binary:
            self.skipTest("Set BIRD_TEST_BINARY to validate with BIRD 2")
        with tempfile.TemporaryDirectory() as directory:
            for inline in [True, False]:
                config = Path(directory) / "bird.conf"
                config.write_text(self.render(inline)[0])
                result = subprocess.run([binary, "-p", "-c", str(config)], capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

if __name__ == "__main__":
    unittest.main()
