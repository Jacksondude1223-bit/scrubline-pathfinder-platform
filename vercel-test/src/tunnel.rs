//! Return path validation and deterministic iproute2/nftables rendering.
use crate::{model::*, Result};
use ipnet::IpNet;
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
};
pub fn overhead(t: &Tunnel) -> i64 {
    if t.r#type == "wireguard" {
        60
    } else if t.r#type == "ipip" {
        20
    } else {
        24 + if t.key == 0 { 0 } else { 4 }
    }
}
/// The most clean traffic one tunnel may carry to a customer, summed across the fabric: 2.5 Gbit/s.
pub const MAX_RATE_MBPS: i64 = 2500;
/// The clean-traffic allowance a tunnel actually gets: its own, or the maximum when it sets none.
pub fn rate_mbps(t: &Tunnel) -> i64 {
    if t.rate_mbps == 0 {
        MAX_RATE_MBPS
    } else {
        t.rate_mbps
    }
}
/// The packet size the default packet-rate threshold of on-demand mitigation assumes, so that a
/// flood of small packets reaches it long before it would fill the bandwidth one.
pub const ATTACK_PACKET_BYTES: i64 = 512;
/// The traffic to an on-demand tunnel's prefixes at which its mitigation starts, fabric-wide, in
/// packets a second and kbit/s: the operator's, or half the clean-traffic allowance and the packet
/// rate that is at ATTACK_PACKET_BYTES.
pub fn attack_thresholds(t: &Tunnel) -> (i64, i64) {
    let mbps = if t.attack_mbps > 0 {
        t.attack_mbps
    } else {
        (rate_mbps(t) / 2).max(1)
    };
    let kbps = mbps.saturating_mul(1000);
    let pps = if t.attack_pps > 0 {
        t.attack_pps
    } else {
        (kbps.saturating_mul(1000) / (8 * ATTACK_PACKET_BYTES)).max(1)
    };
    (pps, kbps)
}
/// The MTU of a node-to-node tunnel: GRE without a key over a 1500-byte path.
pub const BACKHAUL_MTU: i64 = 1476;
/// The largest segment that fits a node-to-node tunnel carrying these prefixes.
pub fn backhaul_clamp(prefixes: &[String]) -> i64 {
    BACKHAUL_MTU - if carries_v6(prefixes) { 60 } else { 40 }
}
/// The interface a node-to-node tunnel to `peer` compiles to: a digest of the node id, since ids
/// are longer than the kernel's 15 characters and any truncation of them could collide.
pub fn backhaul_name(peer: &str) -> String {
    use sha2::{Digest, Sha256};
    format!(
        "sbh-{}",
        &hex::encode(Sha256::digest(peer.as_bytes()))[..11]
    )
}
pub fn default_mtu(t: &Tunnel) -> i64 {
    if t.r#type == "wireguard" {
        1420
    } else {
        1500 - overhead(t)
    }
}
pub fn mss_for(mtu: i64) -> i64 {
    (mtu - 40).max(0)
}
fn carries_v6(prefixes: &[String]) -> bool {
    prefixes
        .iter()
        .any(|p| matches!(p.parse::<IpNet>(), Ok(IpNet::V6(_))))
}
// The clamp rule sits in an inet table and rewrites IPv6 SYNs too, whose headers are 60 bytes,
// so a tunnel carrying any IPv6 prefix clamps to fit those.
fn clamp_for(t: &Tunnel, mtu: i64) -> i64 {
    if carries_v6(&t.prefixes) {
        (mtu - 60).max(0)
    } else {
        mss_for(mtu)
    }
}
pub fn validate_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 11
        || !id.as_bytes()[0].is_ascii_lowercase() && !id.as_bytes()[0].is_ascii_digit()
        || !id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    {
        Err("tunnel id must be 1..11 lowercase letters, digits and dashes, starting with a letter or digit".into())
    } else {
        Ok(())
    }
}
pub fn gre_counter_target(tunnel: &NodeTunnel) -> Option<(&str, &str)> {
    let [prefix] = tunnel.prefixes.as_slice() else {
        return None;
    };
    if !matches!(tunnel.r#type.as_str(), "gre" | "wireguard")
        || !matches!(prefix.parse::<ipnet::Ipv4Net>(), Ok(net) if net.prefix_len() == 32)
        || interface_name(&tunnel.id).ok().as_deref() != Some(&tunnel.interface)
    {
        return None;
    }
    Some((prefix.as_str(), tunnel.interface.as_str()))
}

pub fn gre_counter_targets(program: &Program) -> impl Iterator<Item = (&str, &str)> {
    program
        .tunnels
        .iter()
        .filter_map(gre_counter_target)
        .filter(|(prefix, _)| program.prefixes.iter().any(|p| p == prefix))
}

pub fn interface_name(id: &str) -> Result<String> {
    validate_id(id)?;
    Ok(format!("scr-{id}"))
}
pub fn validate(t: &Tunnel, protected: Option<&HashSet<String>>) -> Result<()> {
    validate_id(&t.id)?;
    if t.r#type != "wireguard" && t.wireguard.is_some() {
        return Err("wireguard options require the wireguard transport".into());
    }
    match t.r#type.as_str() {
        "" | "gre" => {}
        "wireguard" => crate::wireguard::validate(t)?,
        "ipip" if t.key == 0 => {}
        "ipip" => return Err("ipip carries no key".into()),
        _ => return Err("unknown tunnel type".into()),
    }
    if !["", "both", "return"].contains(&t.direction.as_str()) {
        return Err("direction must be both or return".into());
    }
    if !(0..=MAX_RATE_MBPS).contains(&t.rate_mbps) {
        return Err(format!(
            "rate_mbps must be within 1..{MAX_RATE_MBPS} (2.5 Gbit/s); 0 takes the maximum"
        ));
    }
    if t.attack_pps < 0 || t.attack_mbps < 0 {
        return Err("attack_pps and attack_mbps must not be negative".into());
    }
    match t.mitigation.as_str() {
        "on_demand" => {}
        "" | "always" if t.attack_pps != 0 || t.attack_mbps != 0 => {
            return Err(
                "attack_pps and attack_mbps start on-demand mitigation; set mitigation to on_demand to use them"
                    .into(),
            )
        }
        "" | "always" => {}
        _ => return Err("mitigation must be always or on_demand".into()),
    }
    let mut disabled = HashSet::new();
    if t.disabled
        .iter()
        .any(|id| id.trim().is_empty() || !disabled.insert(id))
    {
        return Err("disabled must list distinct node ids".into());
    }
    let remote = if t.r#type == "wireguard" && t.remote.is_empty() {
        Ipv4Addr::UNSPECIFIED
    } else {
        t.remote.parse::<Ipv4Addr>().map_err(|e| e.to_string())?
    };
    if (remote.is_unspecified() && t.r#type != "wireguard")
        || remote.is_multicast()
        || remote.is_loopback()
    {
        return Err("remote is not a usable endpoint".into());
    }
    if !t.local.is_empty() {
        let local = t
            .local
            .parse::<Ipv4Addr>()
            .map_err(|_| "local must be IPv4")?;
        if local.is_unspecified() || local.is_multicast() || local.is_loopback() || local == remote
        {
            return Err("local is not a usable dedicated endpoint".into());
        }
        if t.node.is_empty() {
            return Err("a dedicated local endpoint requires a pinned node".into());
        }
    }
    if let Some(forward) = &t.port_forward {
        validate_port_forward(forward)?;
        if t.local.is_empty()
            || t.r#type == "ipip"
            || t.standalone
            || t.direction == "return"
            || t.mitigation == "on_demand"
            || t.prefixes != [format!("{}/32", t.local)]
        {
            return Err("port forwarding requires an always-on bidirectional dedicated GRE carrying its local IPv4 /32".into());
        }
    }
    if t.standalone {
        if !t.prefixes.is_empty() || t.r#type == "ipip" || t.mitigation == "on_demand" {
            return Err("standalone tunnels require GRE, no prefixes, and always-on mode".into());
        }
    } else if t.prefixes.is_empty() {
        return Err("tunnel needs at least one prefix or standalone GRE mode".into());
    }
    let mut seen = HashSet::new();
    for prefix in &t.prefixes {
        prefix.parse::<IpNet>().map_err(|e| e.to_string())?;
        if !seen.insert(prefix) {
            return Err(format!("duplicate prefix {prefix}"));
        }
        if protected.is_some_and(|ps| !ps.contains(prefix)) {
            return Err(format!("prefix {prefix} is not protected"));
        }
    }
    if t.r#type == "ipip" && carries_v6(&t.prefixes) {
        return Err("ipip carries IPv4 only; use gre for a tunnel with IPv6 prefixes".into());
    }
    if t.mtu != 0 && !(576..=default_mtu(t)).contains(&t.mtu) {
        return Err("MTU does not fit the IPv4 path".into());
    }
    let mtu = if t.mtu == 0 { default_mtu(t) } else { t.mtu };
    if t.mss_clamp != 0 && !(536..=clamp_for(t, mtu)).contains(&t.mss_clamp) {
        return Err("MSS clamp does not fit the MTU".into());
    }
    Ok(())
}
fn validate_port_forward(forward: &crate::model::PortForward) -> Result<()> {
    let [a, b, ..] = forward.backend.octets();
    if a != 198 || !(18..=19).contains(&b) {
        return Err(
            "port forwarding backend must use the reserved 198.18.0.0/15 tunnel range".into(),
        );
    }
    let ports: HashSet<u16> = forward.ports.iter().copied().collect();
    if ports.len() != forward.ports.len()
        || ports.is_empty()
        || ports.len() > 16
        || ports.contains(&0)
    {
        return Err("port forwarding needs 1 to 16 distinct TCP/UDP ports".into());
    }
    Ok(())
}

pub fn local_endpoint<'a>(t: &'a Tunnel, n: &'a Node) -> &'a str {
    if t.local.is_empty() {
        &n.tunnel_src
    } else {
        &t.local
    }
}
pub fn for_node(t: &Tunnel, n: &Node, prefixes: &[String]) -> Result<NodeTunnel> {
    if !t.local.is_empty() && t.node != n.id {
        return Err("dedicated endpoint belongs to a different node".into());
    }
    let local = local_endpoint(t, n)
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("node {} has no usable IPv4 tunnel_src", n.id))?;
    let mtu = if t.mtu == 0 { default_mtu(t) } else { t.mtu };
    let mut prefixes = prefixes.to_vec();
    prefixes.sort();
    let on_demand = t.mitigation == "on_demand";
    let (attack_pps, attack_kbps) = if on_demand {
        attack_thresholds(t)
    } else {
        (0, 0)
    };
    Ok(NodeTunnel {
        id: t.id.clone(),
        wireguard: t.wireguard.clone(),
        r#type: if t.r#type.is_empty() {
            "gre".into()
        } else {
            t.r#type.clone()
        },
        local: local.to_string(),
        port_forward: t.port_forward.clone(),
        remote: t.remote.clone(),
        prefixes,
        mtu,
        mss_clamp: if t.mss_clamp == 0 {
            clamp_for(t, mtu)
        } else {
            t.mss_clamp
        },
        key: t.key,
        required: t.required,
        interface: interface_name(&t.id)?,
        comment: t.comment.clone(),
        direction: if t.standalone {
            "return".into()
        } else {
            t.direction.clone()
        },
        sources: {
            let mut all = t.prefixes.clone();
            all.sort();
            all
        },
        // Only the whole policy says which other tunnels' prefixes sit inside this one's.
        foreign: Vec::new(),
        // The whole allowance; compiling the fabric splits it among the nodes sending.
        rate_kbps: rate_mbps(t).saturating_mul(1000),
        mitigation: if on_demand {
            "on_demand".into()
        } else {
            String::new()
        },
        // Fabric-wide as well, and split the same way.
        attack_pps,
        attack_kbps,
    })
}
/// Whether the customer's replies come back up this tunnel to the node.
pub fn carries_replies(t: &NodeTunnel) -> bool {
    t.direction != "return"
}
/// The networks of one address family in `nets`, with any inside another of them left out: an
/// nftables interval set refuses overlapping elements on older releases.
fn outermost(nets: &[IpNet], v4: bool) -> Vec<IpNet> {
    let mut out: Vec<IpNet> = nets
        .iter()
        .filter(|n| matches!(n, IpNet::V4(_)) == v4)
        .filter(|n| {
            !nets
                .iter()
                .any(|o| o.prefix_len() < n.prefix_len() && o.contains(*n))
        })
        .copied()
        .collect();
    out.sort();
    out.dedup();
    out
}
/// `net` less every network in `holes`, as whole networks.
fn subtract(net: IpNet, holes: &[IpNet]) -> Vec<IpNet> {
    if holes.iter().any(|h| h.contains(&net)) {
        return vec![];
    }
    if !holes.iter().any(|h| net.contains(h)) {
        return vec![net];
    }
    net.subnets(net.prefix_len() + 1)
        .map(|halves| halves.flat_map(|half| subtract(half, holes)).collect())
        .unwrap_or_default()
}
/// Where replies up a tunnel may come from: every address whose most specific covering prefix,
/// among all the tunnels' prefixes, is one of this tunnel's. Routing goes by the most specific
/// prefix, so that is whose customer an address is.
fn owned(mine: &[IpNet], theirs: &[IpNet]) -> Vec<IpNet> {
    let all: Vec<IpNet> = mine.iter().chain(theirs).copied().collect();
    let mut out = Vec::new();
    for p in mine {
        let inside: Vec<IpNet> = all
            .iter()
            .filter(|q| q.prefix_len() > p.prefix_len() && p.contains(*q))
            .copied()
            .collect();
        out.extend(subtract(*p, &inside));
    }
    IpNet::aggregate(&out)
}
fn nets(prefixes: &[String]) -> Result<Vec<IpNet>> {
    prefixes
        .iter()
        .map(|p| Ok(p.parse::<IpNet>().map_err(|e| e.to_string())?.trunc()))
        .collect()
}
fn listed(nets: &[IpNet]) -> String {
    nets.iter()
        .map(IpNet::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}
/// The rules for traffic coming back up a tunnel: the customer's replies, which the node forwards
/// to the internet. Only the tunnel's own prefixes may be sources, or the tunnel would be an open
/// relay for anything the customer's edge sends into it, and SYNs leaving through it are clamped
/// so the far side's segments fit the tunnel too. A more specific prefix of another tunnel inside
/// one of this tunnel's is that customer's, so it is refused as a source here, whether or not
/// that tunnel is built on this node. A tunnel that carries no replies forwards nothing that
/// comes up it.
pub fn reply_commands(tunnels: &[NodeTunnel]) -> Result<Vec<String>> {
    let mut rows: Vec<_> = tunnels.iter().collect();
    rows.sort_by_key(|t| &t.id);
    let mut lines = Vec::new();
    for t in &rows {
        let name = interface_name(&t.id)?;
        let rule =
            |tail: String| format!("nft add rule inet scrubline forward iifname \"{name}\" {tail}");
        if let Some(forward) = &t.port_forward {
            lines.push(rule("meta nfproto ipv6 drop".into()));
            lines.push(rule(format!("ip saddr != {} drop", forward.backend)));
            lines.push(rule("ct direction != reply drop".into()));
            lines.push(rule("ct status & dnat == 0 drop".into()));
            let ports = format_ports(&forward.ports);
            for protocol in ["tcp", "udp"] {
                lines.push(rule(format!("{protocol} sport != {{ {ports} }} drop")));
            }
            if t.mss_clamp > 0 {
                lines.push(rule(format!(
                    "tcp flags syn tcp option maxseg size set {}",
                    t.mss_clamp
                )));
            }
            continue;
        }
        if !carries_replies(t) {
            lines.push(rule("drop".into()));
            continue;
        }
        // Replies may come from any of the tunnel's prefixes, not only the ones this node
        // announces: a customer routes them up whichever tunnel it likes. A program from a control
        // plane that sends neither list falls back to what this node knows.
        let mine = nets(if t.sources.is_empty() {
            &t.prefixes
        } else {
            &t.sources
        })?;
        let mut theirs = nets(&t.foreign)?;
        for other in rows.iter().filter(|o| o.id != t.id) {
            theirs.extend(nets(if other.sources.is_empty() {
                &other.prefixes
            } else {
                &other.sources
            })?);
        }
        let owned = owned(&mine, &theirs);
        for (family, match_on, v4) in [("ipv4", "ip", true), ("ipv6", "ip6", false)] {
            let envelope = outermost(&mine, v4);
            let foreign =
                IpNet::aggregate(&envelope.iter().flat_map(|p| subtract(*p, &owned)).collect());
            if !foreign.is_empty() {
                lines.push(rule(format!(
                    "{match_on} saddr {{ {} }} drop",
                    listed(&foreign)
                )));
            }
            lines.push(rule(if envelope.is_empty() {
                format!("meta nfproto {family} drop")
            } else {
                format!("{match_on} saddr != {{ {} }} drop", listed(&envelope))
            }));
        }
        if t.mss_clamp > 0 {
            lines.push(rule(format!(
                "tcp flags syn tcp option maxseg size set {}",
                t.mss_clamp
            )));
        }
    }
    Ok(lines)
}
/// The least the queue under a tunnel's token bucket may hold, in bytes: enough for a slow share
/// to take a burst of full frames.
pub const QUEUE_MIN: i64 = 128 << 10;
/// The most it may hold, which is fq_codel's own default.
pub const QUEUE_MAX: i64 = 32 << 20;
/// What the queue under a token bucket at `rate_kbps` may hold: about 100ms at the rate.
pub fn queue_bytes(rate_kbps: i64) -> i64 {
    (rate_kbps.saturating_mul(25) / 2).clamp(QUEUE_MIN, QUEUE_MAX)
}
/// Holds the clean traffic going down each tunnel to this node's share of its allowance, without
/// making a game's packets wait for it.
///
/// A token bucket sets the rate. It is a shaper rather than a policer, so TCP sees queueing it can
/// back off from instead of drops. Its burst covers 10ms at the rate, and never less than 32KiB,
/// so a slow share still passes a full frame and stays within what tbf can represent.
///
/// Under it, fq_codel keeps the queue. Each flow waits in its own queue, and a flow sending a
/// little at a time, like a game's ticks, goes ahead of one filling the allowance, like a download
/// or what is left of a flood. A queue that stands longer than 5ms is cut back. A single FIFO
/// would hold every packet in one line instead, behind everything else at the allowance. The
/// bucket's `latency` only sizes the FIFO the kernel gives it until fq_codel takes its place, and
/// what is left if fq_codel cannot be loaded.
///
/// The queue's memory is held to about 100ms at the rate, and never less than 128KiB. That bounds
/// what a node's queues hold together to what its links fill in about a tenth of a second.
pub fn rate_commands(tunnels: &[NodeTunnel]) -> Result<Vec<String>> {
    let mut rows: Vec<_> = tunnels.iter().filter(|t| t.rate_kbps > 0).collect();
    rows.sort_by_key(|t| &t.id);
    let mut lines = Vec::new();
    for t in rows {
        let name = interface_name(&t.id)?;
        let burst = (t.rate_kbps.saturating_mul(5) / 4).max(32768);
        lines.push(format!(
            "tc qdisc replace dev {name} root handle 1: tbf rate {}kbit burst {burst} latency 5ms",
            t.rate_kbps
        ));
        lines.push(format!(
            "tc qdisc replace dev {name} parent 1:1 handle 10: fq_codel memory_limit {}",
            queue_bytes(t.rate_kbps)
        ));
    }
    Ok(lines)
}
/// The node-to-node tunnels, the routes into them, and what may arrive over them: clean traffic
/// for the customers pinned to this node, and nothing else, so another node, or anyone who can
/// forge one, cannot relay through this one.
pub fn backhaul_commands(backhaul: &[Backhaul], pinned: &[String]) -> Result<Vec<String>> {
    let mut rows: Vec<_> = backhaul.iter().collect();
    rows.sort_by_key(|b| &b.interface);
    let mut lines = Vec::new();
    for b in &rows {
        let name = &b.interface;
        if name.len() != 15
            || !name.starts_with("sbh-")
            || !name[4..].bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(format!("invalid backhaul interface {name:?}"));
        }
        let local = b.local.parse::<Ipv4Addr>().map_err(|e| e.to_string())?;
        let remote = b.remote.parse::<Ipv4Addr>().map_err(|e| e.to_string())?;
        if local == remote {
            return Err("local and remote endpoints are the same".into());
        }
        if b.mtu < 576 {
            return Err("MTU below the IPv4 minimum".into());
        }
        lines.push(format!(
            "ip link add {name} type gre local {local} remote {remote}"
        ));
        lines.push(format!("ip link set {name} mtu {} up", b.mtu));
        for net in nets(&b.prefixes)? {
            lines.push(format!("ip route replace {net} dev {name}"));
        }
        if b.mss_clamp > 0 {
            lines.push(format!("nft add rule inet scrubline forward oifname \"{name}\" tcp flags syn tcp option maxseg size set {}", b.mss_clamp));
        }
    }
    if !rows.is_empty() {
        let pinned = nets(pinned)?;
        for (family, match_on, v4) in [("ipv4", "ip", true), ("ipv6", "ip6", false)] {
            let allowed = outermost(&pinned, v4);
            lines.push(if allowed.is_empty() {
                format!("nft add rule inet scrubline forward iifname \"sbh-*\" meta nfproto {family} drop")
            } else {
                format!(
                    "nft add rule inet scrubline forward iifname \"sbh-*\" {match_on} daddr != {{ {} }} drop",
                    listed(&allowed)
                )
            });
        }
    }
    Ok(lines)
}
/// The firewall for tunnels: GRE and IPIP (protocols 47 and 4, by number, so the ruleset does
/// not depend on /etc/protocols) are accepted only from the addresses this node has tunnels with.
/// Tunnel endpoints are IPv4, so neither is accepted over IPv6 at all.
pub fn firewall_commands(peers: &[String]) -> Result<Vec<String>> {
    let mut allowed = Vec::new();
    for p in peers {
        allowed.push(p.parse::<Ipv4Addr>().map_err(|e| e.to_string())?);
    }
    allowed.sort();
    allowed.dedup();
    let mut lines = vec![if allowed.is_empty() {
        "nft add rule inet scrubline input meta l4proto { 47, 4 } drop".to_string()
    } else {
        format!(
            "nft add rule inet scrubline input meta l4proto {{ 47, 4 }} ip saddr != {{ {} }} drop",
            allowed
                .iter()
                .map(Ipv4Addr::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
    }];
    lines.push(
        "nft add rule inet scrubline input meta nfproto ipv6 meta l4proto { 47, 4 } drop".into(),
    );
    Ok(lines)
}
/// Everything a node's program asks of the box for its tunnels, in the order it applies: the
/// customer tunnels and the node-to-node ones with their routes, then the forwarding and firewall
/// rules, then the shapers. The rules assume the `inet scrubline` table with its `forward` and
/// `input` chains, which the provisioner creates.
pub fn render(prog: &Program) -> Result<Vec<String>> {
    let mut lines = commands(&prog.tunnels)?;
    lines.extend(backhaul_commands(&prog.backhaul, &prog.pinned)?);
    lines.extend(reply_commands(&prog.tunnels)?);
    for addr in &prog.forwarding_ips {
        let addr = addr.parse::<Ipv4Addr>().map_err(|e| e.to_string())?;
        lines.push(format!(
            "nft add rule inet scrubline input ip daddr {addr} meta l4proto != 47 drop"
        ));
    }
    for tunnel in &prog.tunnels {
        if tunnel.port_forward.is_some()
            || (tunnel.prefixes.is_empty() && tunnel.sources.is_empty() && !carries_replies(tunnel))
        {
            let interface = interface_name(&tunnel.id)?;
            lines.push(format!(
                "nft add rule inet scrubline input iifname \"{interface}\" drop"
            ));
        }
    }
    // The ends of this node's own tunnels are always peers, whatever the list from the control
    // plane says: one from before the list existed sends none, and that is no reason to cut
    // this node's customers off.
    let mut peers = prog.tunnel_peers.clone();
    peers.extend(
        prog.tunnels
            .iter()
            .filter(|t| t.r#type != "wireguard")
            .map(|t| t.remote.clone()),
    );
    peers.extend(prog.backhaul.iter().map(|b| b.remote.clone()));
    lines.extend(firewall_commands(&peers)?);
    lines.extend(rate_commands(&prog.tunnels)?);
    Ok(lines)
}
/// The game filters a node enforces inline: enforcing (not observe-only) layer-4 profiles bound to
/// one UDP port. TCP stays on the kernel path: a handshake segment carries no payload for a
/// profile to judge, and HTTP rules need the connection's context.
pub fn inline_filters(games: &[GameFilter]) -> Vec<&GameFilter> {
    games
        .iter()
        .filter(|g| {
            !g.observe
                && (g.custom.is_some() || !g.profile.is_empty())
                && matches!(g.proto.to_ascii_lowercase().as_str(), "udp" | "" | "any")
                && (1..=65535).contains(&g.dport)
        })
        .collect()
}
/// The rules that hand forwarded UDP going down a tunnel to an enforcing game filter's port to the
/// agent on NFQUEUE `queue`, one rule per protected network and port. They sit in their own chain,
/// after the forwarding rules, so a packet those drop never reaches the agent, and a verdict of
/// accept ends only this chain. `bypass` forwards the packets unjudged while no agent listens, so
/// a stopped or restarting agent costs filtering, not the customers' traffic.
pub fn inline_commands(prog: &Program, queue: u16) -> Result<Vec<String>> {
    let filters = inline_filters(&prog.games);
    let mut rows: Vec<_> = prog.tunnels.iter().filter(|t| carries_replies(t)).collect();
    rows.sort_by_key(|t| &t.id);
    let mut lines = Vec::new();
    let mut forwarding = false;
    for t in rows {
        let name = interface_name(&t.id)?;
        for net in nets(&t.prefixes)? {
            for g in &filters {
                // A port-forwarding tunnel's packets reach the forward hook already translated,
                // so they are matched by the backend address, on the ports the tunnel forwards.
                if let Some(forward) = &t.port_forward {
                    let bound = g.dst_cidr.is_empty()
                        || g.dst_cidr
                            .parse::<IpNet>()
                            .map_err(|e| format!("game filter {}: {e}", g.id))?
                            .contains(&net);
                    if !bound || !forward.ports.iter().any(|p| i64::from(*p) == g.dport) {
                        continue;
                    }
                    let line = format!(
                        "nft add rule inet scrubline game_inline oifname \"{name}\" ip daddr {}/32 udp dport {} queue num {queue} bypass",
                        forward.backend, g.dport
                    );
                    if !lines.contains(&line) {
                        lines.push(line);
                    }
                    forwarding = true;
                    continue;
                }
                let target = if g.dst_cidr.is_empty() {
                    Some(net)
                } else {
                    let dst = g
                        .dst_cidr
                        .parse::<IpNet>()
                        .map_err(|e| format!("game filter {}: {e}", g.id))?
                        .trunc();
                    if dst.contains(&net) {
                        Some(net)
                    } else if net.contains(&dst) {
                        Some(dst)
                    } else {
                        None
                    }
                };
                let Some(target) = target else { continue };
                let family = if target.addr().is_ipv4() { "ip" } else { "ip6" };
                let line = format!(
                    "nft add rule inet scrubline game_inline oifname \"{name}\" {family} daddr {target} udp dport {} queue num {queue} bypass",
                    g.dport
                );
                if !lines.contains(&line) {
                    lines.push(line);
                }
            }
        }
    }
    if forwarding {
        lines.push(format!(
            "nft add rule inet scrubline challenge_out meta mark {} notrack",
            crate::inline::REPLY_MARK
        ));
    }
    Ok(lines)
}
fn format_ports(ports: &[u16]) -> String {
    let mut ports = ports.to_vec();
    ports.sort_unstable();
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn commands(tunnels: &[NodeTunnel]) -> Result<Vec<String>> {
    let mut destinations: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let mut rows: Vec<_> = tunnels.iter().collect();
    rows.sort_by_key(|t| &t.id);
    let mut lines = Vec::new();
    for t in rows {
        let name = interface_name(&t.id)?;
        if !t.interface.is_empty() && t.interface != name {
            return Err("interface does not match the tunnel id".into());
        }
        let local = t.local.parse::<Ipv4Addr>().map_err(|e| e.to_string())?;
        let remote = if t.r#type == "wireguard" && t.remote.is_empty() {
            Ipv4Addr::UNSPECIFIED
        } else {
            t.remote.parse::<Ipv4Addr>().map_err(|e| e.to_string())?
        };
        if local == remote {
            return Err("local and remote endpoints are the same".into());
        }
        if t.r#type != "gre" && t.r#type != "ipip" && t.r#type != "wireguard" {
            return Err("unknown tunnel type".into());
        }
        if t.r#type == "ipip" && t.key != 0 {
            return Err("ipip carries no key".into());
        }
        if t.mtu < 576 {
            return Err("MTU below the IPv4 minimum".into());
        }
        let comment: String = t
            .comment
            .chars()
            .filter(|c| c.is_ascii() && (' '..='~').contains(c))
            .take(120)
            .collect();
        if !comment.trim().is_empty() {
            lines.push(format!("# {}", comment.trim()));
        }
        let key = if t.key == 0 {
            String::new()
        } else {
            format!(" key {}", t.key)
        };
        if t.r#type == "wireguard" {
            crate::wireguard::validate_options(
                t.wireguard.as_ref().ok_or("missing wireguard options")?,
            )?;
            lines.push(format!("ip link add {name} type wireguard"));
        } else {
            lines.push(format!(
                "ip link add {name} type {} local {local} remote {remote}{key}",
                t.r#type
            ));
        }
        lines.push(format!("ip link set {name} mtu {} up", t.mtu));
        let mut prefixes = t.prefixes.clone();
        if let Some(forward) = &t.port_forward {
            validate_port_forward(forward)?;
            prefixes = vec![format!("{}/32", forward.backend)];
            lines.push(format!("nft add rule inet scrubline forwarded_hosts oifname \"{name}\" ip daddr {} ct status dnat return", forward.backend));
            let ports = format_ports(&forward.ports);
            for protocol in ["tcp", "udp"] {
                lines.push(format!("nft add rule inet scrubline prerouting iifname != \"scr-*\" iifname != \"sbh-*\" ip daddr {local} {protocol} dport {{ {ports} }} dnat ip to {}", forward.backend));
            }
            for protocol in ["tcp", "udp"] {
                lines.push(format!("nft add rule inet scrubline forward oifname \"{name}\" {protocol} dport != {{ {ports} }} drop"));
            }
            lines.push(format!("nft add rule inet scrubline forward oifname \"{name}\" ct original ip daddr != {local} drop"));
            lines.push(format!(
                "nft add rule inet scrubline forward oifname \"{name}\" ct status & dnat == 0 drop"
            ));
        }
        prefixes.sort();
        for prefix in prefixes {
            let p = prefix.parse::<IpNet>().map_err(|e| e.to_string())?;
            destinations
                .entry(p.trunc().to_string())
                .or_default()
                .push(name.clone());
            lines.push(format!("ip route replace {} dev {name}", p.trunc()));
        }
        if t.mss_clamp > 0 {
            lines.push(format!("nft add rule inet scrubline forward oifname \"{name}\" tcp flags syn tcp option maxseg size set {}",t.mss_clamp));
        }
    }
    for (prefix, mut devices) in destinations {
        devices.sort();
        devices.dedup();
        if devices.len() > 1 {
            lines.retain(|line| !line.starts_with(&format!("ip route replace {prefix} dev ")));
            let hops = devices
                .iter()
                .map(|dev| format!("nexthop dev {dev} weight 1"))
                .collect::<Vec<_>>()
                .join(" ");
            lines.push(format!("ip route replace {prefix} {hops}"));
        }
    }
    Ok(lines)
}
pub fn state_of(reports: &[TunnelStatus]) -> HashMap<String, String> {
    reports
        .iter()
        .map(|r| {
            (
                r.tunnel_id.clone(),
                if r.state == "up" || r.state == "down" {
                    r.state.clone()
                } else {
                    "unknown".into()
                },
            )
        })
        .collect()
}
pub fn deliverable(t: &NodeTunnel, state: &str) -> (bool, String) {
    match state {
        "down" => (false, format!("return tunnel {} is down", t.id)),
        "up" => (true, String::new()),
        _ if t.required => (
            false,
            format!("return tunnel {} is required and has not reported up", t.id),
        ),
        _ => (true, String::new()),
    }
}
pub fn validate_status(state: &str) -> Result<()> {
    if ["up", "down", "unknown"].contains(&state) {
        Ok(())
    } else {
        Err(format!("unknown tunnel state {state:?}"))
    }
}
pub fn parse_key(s: &str) -> Result<u32> {
    if s.is_empty() {
        Ok(0)
    } else {
        s.strip_prefix('+')
            .unwrap_or(s)
            .parse::<u32>()
            .map_err(|e| e.to_string())
    }
}
