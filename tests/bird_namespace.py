#!/usr/bin/env python3
"""Exercise BIRD sessions and FIB changes inside disposable network namespaces."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import uuid

spec = importlib.util.spec_from_file_location("bridge", Path(__file__).parents[1] / "scripts/bird-reconcile.py")
bridge = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bridge)
binary = os.environ["BIRD_TEST_BINARY"]
birdc = str(Path(binary).with_name("birdc"))
suffix = uuid.uuid4().hex[:7]
edge, provider, customer = ["sbgp-" + suffix + "-" + role for role in ("e", "p", "c")]
namespaces = []
processes = []

def run(*args):
    return subprocess.check_output(list(args), stderr=subprocess.STDOUT, text=True, timeout=10)

def ip(namespace, *args):
    return run("ip", "-n", namespace, *args)

def client(socket, *args):
    return run(birdc, "-s", str(socket), *args)

def wait_for(predicate, label):
    end = time.monotonic() + 25
    while time.monotonic() < end:
        try:
            if predicate():
                return
        except subprocess.CalledProcessError:
            pass
        time.sleep(0.25)
    if "socket" in globals():
        print(client(socket, "show", "protocols", "all"), flush=True)
        print(client(socket, "show", "route", "all"), flush=True)
    raise AssertionError(label)

try:
    for name in (edge, provider, customer):
        run("ip", "netns", "add", name)
        namespaces.append(name)
        ip(name, "link", "set", "lo", "up")
    run("ip", "link", "add", "te" + suffix, "type", "veth", "peer", "name", "tp" + suffix)
    run("ip", "link", "set", "te" + suffix, "netns", edge)
    run("ip", "link", "set", "tp" + suffix, "netns", provider)
    ip(edge, "link", "set", "te" + suffix, "name", "up-test")
    ip(provider, "link", "set", "tp" + suffix, "name", "up-test")
    run("ip", "link", "add", "tc" + suffix, "type", "veth", "peer", "name", "tr" + suffix)
    run("ip", "link", "set", "tc" + suffix, "netns", edge)
    run("ip", "link", "set", "tr" + suffix, "netns", customer)
    ip(edge, "link", "set", "tc" + suffix, "name", "scr-test")
    ip(customer, "link", "set", "tr" + suffix, "name", "down-test")
    for name, interface, address in [
        (edge, "up-test", "192.0.2.52/24"),
        (provider, "up-test", "192.0.2.1/24"),
        (edge, "scr-test", "10.0.0.1/30"),
        (customer, "down-test", "10.0.0.2/30"),
    ]:
        ip(name, "address", "add", address, "dev", interface)
        ip(name, "link", "set", interface, "up")
    ip(edge, "route", "add", "default", "via", "192.0.2.1", "metric", "100")
    ip(edge, "route", "add", "203.0.113.10/32", "via", "10.0.0.2", "dev", "scr-test")
    ip(customer, "route", "add", "192.0.2.52/32", "via", "10.0.0.1")

    with tempfile.TemporaryDirectory(prefix="scrubline-bgp-test-") as temporary:
        directory = Path(temporary)
        config = bridge.settings({
            "local_as": 64520, "router_id": "192.0.2.52", "local_address": "192.0.2.52",
            "authorized_prefixes": ["203.0.113.0/24"],
            "upstreams": [{"address": "192.0.2.1", "asn": 64521}],
        })
        plan = {"announcements": [
            {"prefix": "203.0.113.10/32", "state": "announce"},
            {"prefix": "203.0.113.0/24", "state": "announce"},
        ]}
        peers = {"sessions": [{"id": "test", "peer_ip": "10.0.0.2", "peer_as": 64512, "prefixes": ["203.0.113.0/24"]}]}
        tunnels = {"iproute2": ["ip link add scr-test type gre remote 198.51.100.2 local 198.51.100.1"]}
        links = json.loads(ip(edge, "-j", "address", "show"))
        routes = json.loads(ip(edge, "-j", "route", "show"))
        text, _ = bridge.render(config, plan, peers, tunnels, routes, links, {"10.0.0.2": {"dev": "scr-test"}})
        (directory / "edge.conf").write_text(text)
        (directory / "provider.conf").write_text("""
router id 192.0.2.1;
protocol device { }
protocol static defaults { ipv4; route 0.0.0.0/0 blackhole; route 192.0.2.0/24 blackhole; }
protocol bgp provider { local 192.0.2.1 as 64521; neighbor 192.0.2.52 as 64520;
  ipv4 { import all; export all; }; }
""")
        (directory / "customer.conf").write_text("""
router id 10.0.0.2;
protocol device { }
protocol static customer_routes { ipv4; route 203.0.113.0/24 blackhole; route 198.51.100.0/24 blackhole; }
protocol bgp customer { local 10.0.0.2 as 64512; neighbor 192.0.2.52 as 64520; multihop 2;
  ipv4 { import all; export all; }; }
""")
        for name, label in [(edge, "edge"), (provider, "provider"), (customer, "customer")]:
            process = subprocess.Popen(
                ["ip", "netns", "exec", name, binary, "-f", "-c", str(directory / (label + ".conf")), "-s", str(directory / (label + ".sock"))],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            processes.append(process)
        socket = directory / "edge.sock"
        wait_for(lambda: client(socket, "show", "protocols").count("Established") == 2, "Both test BGP sessions must establish")
        wait_for(lambda: "203.0.113.0/24" in client(socket, "show", "route", "export", "upstream_0"), "The owned aggregate must export upstream")
        exported = client(socket, "show", "route", "export", "upstream_0")
        assert "203.0.113.0/24" in exported and "203.0.113.10/32" not in exported
        received = client(socket, "show", "route", "protocol", bridge.protocol_name("test"))
        assert "203.0.113.0/24" in received and "198.51.100.0/24" not in received
        upstream = client(socket, "show", "route", "protocol", "upstream_0")
        assert "0.0.0.0/0" in upstream and "192.0.2.0/24" not in upstream
        wait_for(lambda: json.loads(ip(edge, "-j", "route", "get", "203.0.113.55"))[0].get("dev") == "scr-test", "Customer traffic must use the scrubbed interface")
        default = json.loads(ip(edge, "-j", "route", "get", "1.1.1.1"))[0]
        assert default["gateway"] == "192.0.2.1" and default["dev"] == "up-test"

        text, _ = bridge.render(config, plan, peers, tunnels, routes, links, {"10.0.0.2": {"dev": "scr-test"}}, False)
        bridge.apply(text, directory / "edge.conf", binary, birdc, str(socket))
        wait_for(lambda: "203.0.113.0/24" not in client(socket, "show", "route", "export", "upstream_0"), "Filter failure must withdraw the export")
        assert json.loads(ip(edge, "-j", "route", "get", "1.1.1.1"))[0]["gateway"] == "192.0.2.1"
        print("Passed isolated upstream/customer eBGP, export limits, kernel forwarding and withdrawal tests")
finally:
    for process in processes:
        process.terminate()
    for process in processes:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    for name in reversed(namespaces):
        subprocess.run(["ip", "netns", "delete", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
