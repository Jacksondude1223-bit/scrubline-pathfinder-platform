#!/usr/bin/env python3
"""Reconcile the node's routing plan into an isolated BIRD instance."""
import argparse
import fcntl
import ipaddress
import json
import os
import grp
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import time
import urllib.request

MAX_RESPONSE = 4 * 1024 * 1024
SAFE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")

def integer(value, low, high, name):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError("Invalid " + name)
    return value

def address(value):
    return str(ipaddress.IPv4Address(value))

def prefix(value):
    network = ipaddress.IPv4Network(value, strict=True)
    if network.prefixlen == 0:
        raise ValueError("A default route cannot be a protected export")
    return network

def quoted(value):
    if not isinstance(value, str) or len(value) > 80 or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise ValueError("Invalid BGP password")
    if chr(34) in value or chr(92) in value:
        raise ValueError("Invalid BGP password")
    return json.dumps(value)

def settings(raw):
    config = dict(raw)
    config["local_as"] = integer(raw["local_as"], 1, 4294967295, "local ASN")
    config["inline_queue"] = integer(raw.get("inline_queue", 0), 0, 65535, "inline queue")
    config["router_id"] = address(raw["router_id"])
    config["local_address"] = address(raw["local_address"])
    config["authorized_prefixes"] = sorted({str(prefix(p)) for p in raw["authorized_prefixes"]})
    if not config["authorized_prefixes"] or len(config["authorized_prefixes"]) > 1000:
        raise ValueError("Configure one to 1000 authorized prefixes")
    peers = []
    for index, peer in enumerate(raw["upstreams"]):
        item = dict(peer)
        item["address"] = address(peer["address"])
        item["asn"] = integer(peer["asn"], 1, 4294967295, "upstream ASN")
        item["maximum_prefixes"] = integer(peer.get("maximum_prefixes", 1), 1, 100000, "maximum prefixes")
        if item.get("password"):
            quoted(item["password"])
        peers.append(item)
    if not peers or len(peers) > 16 or len({p["address"] for p in peers}) != len(peers):
        raise ValueError("Configure one to 16 distinct upstream peers")
    config["upstreams"] = peers
    return config

def command(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise RuntimeError("Command failed: " + argv[0])
    return result.stdout

def route_network(route):
    value = route.get("dst", "default")
    if value == "default":
        return None
    try:
        return ipaddress.IPv4Network(value if "/" in value else value + "/32", strict=True)
    except (ValueError, TypeError):
        return None

def tunnel_interfaces(tunnels):
    names = set()
    if tunnels.get("error"):
        raise ValueError("Tunnel plan is not ready")
    for line in tunnels.get("iproute2", []):
        words = shlex.split(line)
        if words[:3] == ["ip", "link", "add"]:
            name = words[4] if words[3] == "name" else words[3]
            if re.fullmatch(r"scr-[a-z0-9]+", name):
                names.add(name)
    return names

def protocol_name(session_id):
    if not SAFE_NAME.fullmatch(session_id):
        raise ValueError("Invalid session identifier")
    # Hex encoding preserves uniqueness between identifiers containing '-' and '_'.
    return "customer_" + session_id.encode("ascii").hex()

def render(config, plan, sessions, tunnels, routes, links, peer_paths, inline_ready=True):
    configured = [prefix(p) for p in config["authorized_prefixes"]]
    active = {}
    withdrawals = set()
    for row in plan.get("announcements", []):
        network = prefix(row["prefix"])
        if row.get("state") == "announce" and any(network.subnet_of(p) for p in configured):
            active[network] = row
        elif row.get("state") == "withdraw":
            withdrawals.add(network)
        elif row.get("state") not in ("announce", "withdraw"):
            raise ValueError("Unknown announcement state")
    for tunnel in tunnels.get("tunnels", []):
        for value in tunnel.get("prefixes", []):
            network = prefix(value)
            if network not in withdrawals and any(network.subnet_of(p) for p in configured):
                active.setdefault(network, {"prefix": str(network), "state": "announce"})
    live_links = {
        link["ifname"] for link in links
        if "UP" in link.get("flags", []) and link.get("operstate") not in ("DOWN", "LOWERLAYERDOWN")
    }
    managed = tunnel_interfaces(tunnels) & live_links
    if not inline_ready:
        active = {}
    ready = {
        network for route in routes
        if route.get("type", "unicast") == "unicast" and (route.get("dev") in managed or (route.get("nexthops") and all(hop.get("dev") in managed for hop in route["nexthops"])))
        and (network := route_network(route)) in active
    }
    origins = [p for p in configured if any(n.subnet_of(p) for n in ready)]
    customers = []
    all_names = set()
    local_ips = {a["local"] for link in links for a in link.get("addr_info", []) if a.get("family") == "inet"}
    if config["local_address"] not in local_ips:
        raise ValueError("The configured BGP source address is not assigned to this host")
    for session in sessions.get("sessions", []):
        name = protocol_name(session["id"])
        if name in all_names:
            raise ValueError("Duplicate session identifier")
        all_names.add(name)
        remote = address(session["peer_ip"])
        remote_as = integer(session["peer_as"], 1, 4294967295, "customer ASN")
        local_as = session.get("local_as") or config["local_as"]
        if local_as != config["local_as"]:
            raise ValueError("Customer session local ASN differs from this node")
        approved = sorted({prefix(p) for p in session.get("prefixes", []) if prefix(p) in active}, key=str)
        path = peer_paths.get(remote, {})
        if not approved:
            continue
        candidates = set()
        for tunnel in tunnels.get("tunnels", []):
            interface = tunnel.get("interface") or "scr-" + tunnel.get("id", "")
            carried = [prefix(p) for p in tunnel.get("prefixes", [])]
            if interface in managed and all(any(p.subnet_of(net) for net in carried) for p in approved):
                candidates.add(interface)
        if path.get("dev") in managed and path.get("type", "unicast") == "unicast":
            candidates.add(path["dev"])
        if len(candidates) != 1:
            continue
        delivery = next(iter(candidates))
        if any(ipaddress.IPv4Address(remote) in p for p in approved):
            raise ValueError("Customer peering addresses must be outside their advertised prefixes")
        limit = integer(session.get("max_prefixes") or max(8, len(approved) * 4), 1, 100000, "customer prefix limit")
        multihop = integer(session.get("multihop", 0), 0, 255, "multihop")
        customers.append((name, remote, remote_as, session, approved, limit, multihop, delivery))

    names = [item[0] for item in customers]
    customer_condition = " || ".join('proto = "' + n + '"' for n in names) or "false"
    interface_condition = " || ".join('ifname = "' + n + '"' for n in sorted(managed)) or "false"
    origin_terms = ", ".join(str(p) for p in origins)
    lines = [
        "router id " + config["router_id"] + ";",
        "log syslog { warning, error, fatal };",
        "protocol device scrub_devices { scan time 30; }",
        "protocol kernel scrub_kernel {",
        "  learn all; scan time 10;",
        "  ipv4 {",
        "    import all;",
        "    export filter {",
        '      if proto = "scrub_origins" then accept;',
        "      if (" + customer_condition + ") && (" + interface_condition + ") then accept;",
        "      reject;",
        "    };",
        "  };",
        "}",
        "protocol static scrub_origins {",
        "  ipv4 { preference 5; };",
    ]
    for network in origins:
        lines.append("  route " + str(network) + " blackhole;")
    lines.append("}")
    for index, peer in enumerate(config["upstreams"]):
        lines.extend([
            "protocol bgp upstream_" + str(index) + " {",
            "  local " + config["local_address"] + " as " + str(config["local_as"]) + ";",
            "  neighbor " + peer["address"] + " as " + str(peer["asn"]) + ";",
            "  direct; strict bind on; check link on; enforce first as on;",
            "  ipv4 {",
            "    import filter { if net = 0.0.0.0/0 then accept; reject; };",
            "    import limit " + str(peer["maximum_prefixes"]) + " action disable;",
            "    export filter {",
        ])
        if origins:
            lines.append("      if net ~ [ " + origin_terms + " ] && (")
            lines.append('        proto = "scrub_origins" ||')
            lines.append('        (proto = "scrub_kernel" && (' + interface_condition + ")) ||")
            lines.append("        ((" + customer_condition + ") && (" + interface_condition + "))")
            lines.append("      ) then accept;")
        lines.extend(["      reject;", "    };", "    next hop self;", "  };"])
        if peer.get("password"):
            lines.append("  password " + quoted(peer["password"]) + ";")
        lines.append("}")
    for name, remote, remote_as, session, approved, limit, multihop, delivery in customers:
        terms = ", ".join(str(p) for p in approved)
        lines.extend([
            "ipv4 table " + name + "_delivery;",
            "protocol static " + name + "_next_hop {",
            "  ipv4 { table " + name + "_delivery; };",
            "  route " + remote + '/32 via "' + delivery + '";',
            "}",
            "protocol bgp " + name + " {",
            "  local " + config["local_address"] + " as " + str(config["local_as"]) + ";",
            "  neighbor " + remote + " as " + str(remote_as) + ";",
            "  multihop " + str(multihop or 2) + ";",
            "  strict bind on;",
            "  ipv4 {",
            "    gateway recursive;",
            "    igp table " + name + "_delivery;",
            "    import filter {",
            "      if bgp_next_hop != " + remote + " then reject;",
            "      if net ~ [ " + terms + " ] then accept;",
            "      reject;",
            "    };",
            "    import limit " + str(limit) + " action disable;",
            "    export none;",
            "  };",
        ])
        if session.get("password"):
            lines.append("  password " + quoted(session["password"]) + ";")
        if session.get("passive"):
            lines.append("  passive on;")
        lines.append("}")
    return "\n".join(lines) + "\n", {
        "ready_prefixes": sorted(map(str, ready)),
        "advertised_aggregates": list(map(str, origins)),
        "customer_sessions": len(customers),
        "upstream_sessions": len(config["upstreams"]),
    }

def fetch(path):
    token = os.environ.get("SCRUBLINE_NODE_API_TOKEN", "")
    if not token:
        raise ValueError("SCRUBLINE_NODE_API_TOKEN is missing")
    request = urllib.request.Request("http://127.0.0.1:9091" + path, headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(request, timeout=3) as result:
        raw = result.read(MAX_RESPONSE + 1)
    if len(raw) > MAX_RESPONSE:
        raise ValueError("Node response is too large")
    return json.loads(raw)

def reconcile_endpoint_addresses(config, tunnels):
    if tunnels.get("error"):
        raise ValueError("Tunnel configuration is not ready")
    authorized = [prefix(value) for value in config["authorized_prefixes"]]
    desired = set()
    for tunnel in tunnels.get("tunnels", []):
        local = tunnel.get("local")
        if local and any(ipaddress.IPv4Address(local) in network for network in authorized):
            local = address(local)
            if any(ipaddress.IPv4Address(local) in prefix(p) for p in tunnel.get("prefixes", [])):
                raise ValueError("A tunnel endpoint cannot also be its protected address")
            desired.add(local)
    links = json.loads(command(["ip", "-j", "-4", "address", "show"]))
    present = {entry["local"] for link in links for entry in link.get("addr_info", [])}
    for local in sorted(desired - present):
        label = "lo:sb" + ipaddress.IPv4Address(local).packed.hex()
        command(["ip", "address", "add", local + "/32", "dev", "lo", "label", label])
    for link in links:
        if link["ifname"] != "lo":
            continue
        for entry in link.get("addr_info", []):
            if entry.get("label", "").startswith("lo:sb") and entry["local"] not in desired:
                command(["ip", "address", "del", entry["local"] + "/32", "dev", "lo"])

def snapshot(config, manage_addresses=False):
    plan = fetch("/bgp")
    sessions = fetch("/sessions")
    tunnels = fetch("/tunnels")
    if not plan.get("node") or sessions.get("node") != plan["node"]:
        raise ValueError("Inconsistent node routing snapshot")
    if manage_addresses:
        reconcile_endpoint_addresses(config, tunnels)
    routes = json.loads(command(["ip", "-j", "-4", "route", "show", "table", "main"]))
    links = json.loads(command(["ip", "-j", "address", "show"]))
    paths = {}
    for row in sessions.get("sessions", []):
        remote = address(row["peer_ip"])
        entries = json.loads(command(["ip", "-j", "route", "get", remote, "from", config["local_address"]]))
        paths[remote] = entries[0] if entries else {}
    queued = Path("/proc/net/netfilter/nfnetlink_queue")
    inline_ready = queued.is_file() and any(line.split()[:1] == [str(config["inline_queue"])] for line in queued.read_text().splitlines())
    return render(config, plan, sessions, tunnels, routes, links, paths, inline_ready)

def atomic_write(path, data):
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix="." + path.name, dir=path.parent)
    try:
        with os.fdopen(fd, "w") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.chmod(temporary, 0o600)
        if path.suffix in (".conf", ".candidate"):
            try:
                os.chown(temporary, -1, grp.getgrnam("bird").gr_gid)
                os.chmod(temporary, 0o640)
            except KeyError:
                pass
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)

def apply(config_text, output, bird, birdc, socket):
    if output.is_file() and output.read_text() == config_text:
        return False
    previous = output.read_text() if output.exists() else None
    candidate = output.with_suffix(".candidate")
    atomic_write(candidate, config_text)
    submitted = False
    try:
        command([bird, "-p", "-c", str(candidate)])
        atomic_write(output, config_text)
        submitted = True
        command([birdc, "-s", socket, "configure", json.dumps(str(output)), "timeout", "30"])
        command([birdc, "-s", socket, "configure", "confirm"])
        return True
    except Exception:
        if previous is not None:
            atomic_write(output, previous)
        if submitted:
            try:
                command([birdc, "-s", socket, "configure", "undo"])
            except RuntimeError:
                pass
        raise
    finally:
        candidate.unlink(missing_ok=True)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="/etc/scrubline/bgp.json")
    parser.add_argument("--output", default="/etc/bird/scrubline.conf")
    parser.add_argument("--bird", default="/usr/sbin/bird")
    parser.add_argument("--birdc", default="/usr/sbin/birdc")
    parser.add_argument("--socket", default="/run/scrubline-bird/control.sock")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--bootstrap", action="store_true")
    args = parser.parse_args()
    config = settings(json.loads(Path(args.config).read_text()))
    if args.bootstrap:
        links = json.loads(command(["ip", "-j", "address", "show"]))
        text, _ = render(config, {}, {}, {}, [], links, {}, False)
        atomic_write(Path(args.output), text)
        return
    if args.check:
        text, state = snapshot(config)
        print(json.dumps(state, sort_keys=True))
        fd, temporary = tempfile.mkstemp(prefix="scrubline-bird-check-")
        try:
            with os.fdopen(fd, "w") as output:
                output.write(text)
            command([args.bird, "-p", "-c", temporary])
        finally:
            os.unlink(temporary)
        return
    lock = Path("/run/scrubline-bgp-sync.lock").open("w")
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    last_ok = time.monotonic()
    while True:
        try:
            text, state = snapshot(config, manage_addresses=True)
            last_ok = time.monotonic()
            state["state"] = "ready"
        except Exception as error:
            state = {"state": "waiting", "error": str(error)}
            if time.monotonic() - last_ok < 15:
                atomic_write(Path("/run/scrubline-bgp-status.json"), json.dumps(state))
                time.sleep(2)
                continue
            routes = json.loads(command(["ip", "-j", "-4", "route", "show", "table", "main"]))
            links = json.loads(command(["ip", "-j", "address", "show"]))
            text, _ = render(config, {}, {}, {}, routes, links, {}, False)
        try:
            state["changed"] = apply(text, Path(args.output), args.bird, args.birdc, args.socket)
        except Exception as error:
            state = {"state": "error", "error": str(error)}
        atomic_write(Path("/run/scrubline-bgp-status.json"), json.dumps(state, sort_keys=True))
        time.sleep(2)

if __name__ == "__main__":
    main()
