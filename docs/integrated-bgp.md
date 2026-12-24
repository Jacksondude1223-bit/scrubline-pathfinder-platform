# Integrated BIRD routing

The reconciler connects Pathfinder's node routing plan to BIRD 2. Customer BGP next hops resolve in a separate delivery table tied to the managed scrubber interface. BIRD installs their routes through the kernel routing table. The existing nftables and inline game-filter stages process those packets.

The documentation-only example configuration uses AS64520 at 192.0.2.52 and direct eBGP to AS64521 at 192.0.2.1. It accepts only 0.0.0.0/0 and allows only 203.0.113.0/24 to be exported. The learned default remains in BIRD. The operating system retains its configured upstream default.

## Prefix readiness

The /24 is originated when the node has at least one protected route inside that block on a live managed tunnel and the configured inline queue is bound. Pre-routed services are included using the node's tunnel plan. An explicit withdrawal takes precedence. Unallocated addresses in an advertised aggregate use a discard route.

Customer peers inherit their approved prefixes from the node API. Unknown prefixes and third-party next hops are rejected. Their routing next hops are resolved through a dedicated BIRD table for their delivery interface, including when the BGP TCP session uses a public peer address.

Dedicated service endpoints within the authorized block are assigned as /32 loopback aliases. Only aliases bearing the reconciler's lo:sb label are removed when no longer requested by the node. Protected addresses travel through customer tunnels and are kept distinct from their tunnel endpoints.

BIRD performs ordinary reconfiguration with a confirmation timeout. Parse failures preserve the previous file. Node API failures preserve the last configuration for 15 seconds, then clear exports and customer sessions. The configuration does not enable graceful persistence of withdrawn kernel routes.

## Install

Review the configuration and confirm the upstream's authentication settings before activation. Run the installer on the scrubber as root with the configuration file.

```sh
sudo scripts/install-bgp.sh configs/bgp.example.json
```

The installer creates dedicated scrubline-bird and scrubline-bgp-sync services. It masks the distribution's separate bird service to give one instance ownership of BGP port 179. Both services run with low scheduler priority. Set CPUAffinity in a local systemd override after reviewing NIC NUMA placement on the target host. Route filtering and finite import limits bound route-processing work. Throughput and latency still require measurement under representative traffic.

The node API credential is read from /etc/scrubline/node.env. Keep BGP passwords in the root-readable configuration file. The generated BIRD configuration is readable by the bird group. Runtime readiness is recorded in /run/scrubline-bgp-status.json.

```sh
systemctl status scrubline-bird scrubline-bgp-sync
birdc -s /run/scrubline-bird/control.sock show protocols all
birdc -s /run/scrubline-bird/control.sock show route export upstream_0
```

Stopping both services withdraws BIRD-owned routes. The pre-existing static default and Pathfinder tunnel configuration have their own lifecycle.

## Validate

```sh
BIRD_TEST_BINARY=/usr/sbin/bird python3 tests/bird_reconcile.py
sudo BIRD_TEST_BINARY=/usr/sbin/bird python3 tests/bird_namespace.py
```

The namespace test runs upstream and customer BGP speakers in disposable namespaces. It checks prefix filters, the customer forwarding interface, preservation of the default route, and withdrawal when inline readiness is removed. It creates no connection between those namespaces and a production interface.

IPv4 is supported, matching the platform's customer-session model. Additional customer-owned prefixes require an updated authorized-prefix list and the upstream provider's permission and prefix limit.
