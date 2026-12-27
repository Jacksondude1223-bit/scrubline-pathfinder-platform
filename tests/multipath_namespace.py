#!/usr/bin/env python3
import importlib.util
import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import uuid

root = Path(__file__).parents[1]
fixture = json.loads((root / ".multi-fixture.json").read_text())
suffix = uuid.uuid4().hex[:7]
names = {role: "mip-" + suffix + "-" + role for role in ("e", "a", "b", "c")}
created = []
processes = []

def run(*args, data=None):
    return subprocess.check_output(list(args), input=data, text=True, stderr=subprocess.STDOUT, timeout=20)

def ip(role, *args):
    return run("ip", "-n", names[role], *args)

try:
    for name in names.values():
        run("ip", "netns", "add", name)
        created.append(name)
        run("ip", "-n", name, "link", "set", "lo", "up")
    for number, role, edge_address, peer_address in [(1, "a", "192.0.2.1/30", "192.0.2.2/30"), (2, "b", "198.51.100.1/30", "198.51.100.2/30"), (3, "c", "10.9.0.1/30", "10.9.0.2/30")]:
        left, right = "me" + suffix + str(number), "mp" + suffix + str(number)
        run("ip", "link", "add", left, "type", "veth", "peer", "name", right)
        run("ip", "link", "set", left, "netns", names["e"])
        run("ip", "link", "set", right, "netns", names[role])
        ip("e", "address", "add", edge_address, "dev", left)
        ip(role, "address", "add", peer_address, "dev", right)
        ip("e", "link", "set", left, "up")
        ip(role, "link", "set", right, "up")
    ip("c", "route", "add", "default", "via", "10.9.0.1")
    for role, tunnel in zip(("a", "b"), fixture["tunnels"]):
        ip(role, "address", "add", "203.0.113.1/32", "dev", "lo")
        ip(role, "link", "add", "return0", "type", "gre", "local", tunnel["remote"], "remote", tunnel["local"], "key", str(tunnel["key"]))
        ip(role, "link", "set", "return0", "mtu", "1472", "up")
        ip(role, "route", "add", "10.9.0.0/30", "dev", "return0")
    for line in fixture["iproute2"]:
        words = shlex.split(line)
        if words[0] == "ip":
            run("ip", "netns", "exec", names["e"], *words)
    run("ip", "netns", "exec", names["e"], "sysctl", "-qw", "net.ipv4.ip_forward=1")
    run("ip", "netns", "exec", names["e"], "sysctl", "-qw", "net.ipv4.fib_multipath_hash_policy=1")
    run("ip", "netns", "exec", names["e"], "nft", "-f", "-", data=fixture["nft"])
    server = """import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('203.0.113.1',9999))
print('ready',flush=True)
while True:
 data,peer=s.recvfrom(4096)
 s.sendto(sys.argv[1].encode()+b':'+data,peer)
"""
    for role in ("a", "b"):
        process = subprocess.Popen(["ip", "netns", "exec", names[role], sys.executable, "-u", "-c", server, role], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        processes.append(process)
        assert process.stdout.readline().strip() == "ready", "Echo backend did not start"
    client = """import socket,json
seen=set()
counts={}
for port in range(41000,41080):
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
 s.bind(('10.9.0.2',port))
 s.settimeout(2)
 labels=set()
 for number in range(4):
  payload=(str(port)+'-'+str(number)).encode()
  s.sendto(payload,('203.0.113.1',9999))
  response,peer=s.recvfrom(4096)
  label,echo=response.split(b':',1)
  assert echo==payload and peer==('203.0.113.1',9999)
  labels.add(label.decode())
 assert len(labels)==1, 'One flow moved between backends'
 label=labels.pop()
 seen.add(label)
 counts[label]=counts.get(label,0)+1
 s.close()
assert seen=={'a','b'}, 'Connections were not distributed across both tunnels'
print(json.dumps({'flows':80,'roundTrips':320,'backendFlows':counts,'flowAffinity':True}))
"""
    print(run("ip", "netns", "exec", names["c"], sys.executable, "-c", client), flush=True)
    spec = importlib.util.spec_from_file_location("bridge", root / "scripts/bird-reconcile.py")
    bridge = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bridge)
    config = bridge.settings({"local_as": 64520, "local_address": "192.0.2.1", "router_id": "192.0.2.1", "authorized_prefixes": ["203.0.113.0/24"], "upstreams": [{"address":"192.0.2.2","asn":64521}]})
    routes = json.loads(ip("e", "-j", "-4", "route", "show"))
    links = json.loads(ip("e", "-j", "address", "show"))
    text, state = bridge.render(config, {"announcements":[]}, {"sessions":[]}, fixture, routes, links, {}, True)
    assert state["advertised_aggregates"] == ["203.0.113.0/24"]
    with tempfile.NamedTemporaryFile(mode="w", suffix=".conf") as output:
        output.write(text)
        output.flush()
        run("/usr/sbin/bird", "-p", "-c", output.name)
    bad = [dict(row, nexthops=[{"dev":"unknown"}]) if row.get("nexthops") else row for row in routes]
    assert bridge.render(config, {"announcements":[]}, {"sessions":[]}, fixture, bad, links, {}, True)[1]["advertised_aggregates"] == []
    ip("e", "route", "replace", "203.0.113.1/32", "dev", "scr-one")
    result = json.loads(ip("e", "-j", "route", "get", "203.0.113.1", "from", "10.9.0.2", "iif", "me" + suffix + "3"))[0]
    assert result["dev"] == "scr-one"
    print("Passed isolated GRE multipath, full nftables rules, per-flow affinity, bidirectional UDP delivery, BIRD readiness, and group reduction checks")
finally:
    for process in processes:
        process.terminate()
    for process in processes:
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    for name in reversed(created):
        subprocess.run(["ip", "netns", "delete", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
