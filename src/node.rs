//! Node agent: local API, authenticated enrollment, heartbeats, program delivery and model polling.
use crate::{
    bgp, ml,
    model::*,
    pipeline::Pipeline,
    runtime::{self, Flags},
    steering,
    telemetry::Metrics,
    tunnel, Result,
};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
    routing::any,
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, Mutex, MutexGuard},
    time::Duration,
};
use subtle::ConstantTimeEq;
fn ipv4_inventory(proxies: &[Value], blackholes: &[Value]) -> Vec<std::net::Ipv4Addr> {
    let forwarded: HashSet<std::net::Ipv4Addr> = proxies
        .iter()
        .filter_map(|row| row["dst"].as_str()?.parse().ok())
        .collect();
    let mut addresses: Vec<_> = blackholes
        .iter()
        .filter(|row| row["metric"] == 42760 && row["type"] == "blackhole")
        .filter_map(|row| {
            let raw = row["dst"].as_str()?;
            raw.strip_suffix("/32").unwrap_or(raw).parse().ok()
        })
        .filter(|ip| forwarded.contains(ip))
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses.truncate(1024);
    addresses
}

fn discover_routed_ipv4() -> Vec<std::net::Ipv4Addr> {
    let ip = |args: &[&str]| -> Option<Vec<Value>> {
        let output = std::process::Command::new("ip")
            .args(["-j", "-4"])
            .args(args)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        serde_json::from_slice(&output.stdout).ok()
    };
    let (Some(proxy), Some(discard), Some(local)) = (
        ip(&["neigh", "show", "proxy"]),
        ip(&["route", "show", "table", "main", "type", "blackhole"]),
        ip(&["route", "show", "table", "local", "type", "local"]),
    ) else {
        return Vec::new();
    };
    let local: HashSet<std::net::Ipv4Addr> = local
        .iter()
        .filter_map(|row| {
            let raw = row["dst"].as_str()?;
            raw.strip_suffix("/32").unwrap_or(raw).parse().ok()
        })
        .collect();
    ipv4_inventory(&proxy, &discard)
        .into_iter()
        .filter(|ip| !local.contains(ip))
        .collect()
}

pub struct Agent {
    pub node: Node,
    pub pipe: Pipeline,
    local_token: String,
    health: Vec<TunnelStatus>,
    ingress: (Vec<crate::wire::GreCounter>, i64),
    gre_drops: Vec<crate::wire::GreCounter>,
    local_as: i64,
    next_hop: String,
    // Prefixes this node announced that have since left its plan, kept as withdrawals: ExaBGP
    // holds a route until told otherwise, and the pipeline no longer scrubs what it attracts.
    retired: BTreeMap<String, Announcement>,
    // Whether a program from the control plane has been installed. Until one has, the agent
    // knows nothing about this node's tunnels, and an empty answer would read as "none".
    installed: bool,
    // The credential the control plane issued this node, replaced when it enrols again.
    token: String,
    // Wakes the heartbeat loop when the last second's load crosses the mark at which the fabric
    // starts helping, or when an on-demand tunnel's mitigation starts; whether the load was past
    // that mark when last looked at, and how many mitigations had started.
    surge: Arc<tokio::sync::Notify>,
    surging: bool,
    mitigations: u64,
    discovery_capture: BTreeMap<String, crate::discovery_capture::Status>,
    // The NFQUEUE this agent judges forwarded game traffic on, when enforcing inline, and what it
    // has done there.
    inline_queue: Option<u16>,
    inline_games: Option<crate::inline::Status>,
    origins: Option<crate::origins::Sampler>,
}
type Shared = Arc<Mutex<Agent>>;
/// The agent, even after a request panicked while holding it. The control plane's state is
/// durable, so it fails its health check and is restarted; a node's lives in memory (players'
/// sessions, sources' reputation and rates), and the heartbeat loop would die on a poisoned lock
/// and take the node out of the fabric with its process still running. One packet that trips a
/// bug costs that request its answer, not the node.
fn locked(s: &Mutex<Agent>) -> MutexGuard<'_, Agent> {
    s.lock().unwrap_or_else(|poisoned| {
        eprintln!("node: a request panicked; carrying on with the state it left");
        s.clear_poison();
        poisoned.into_inner()
    })
}
fn json_response(code: u16, v: Value) -> Response {
    (StatusCode::from_u16(code).unwrap(), Json(v)).into_response()
}
fn error(code: u16, e: impl ToString) -> Response {
    json_response(code, json!({"error":e.to_string()}))
}
fn text(lines: Vec<String>) -> Response {
    (
        [("Content-Type", "text/plain; charset=utf-8")],
        if lines.is_empty() {
            String::new()
        } else {
            lines.join("\n") + "\n"
        },
    )
        .into_response()
}
// A text format is written straight into a daemon's configuration, so a rendering failure must not
// look like an empty plan: an empty 200 would have a speaker withdraw everything.
fn rendered(lines: Vec<String>, err: &str) -> Response {
    if err.is_empty() {
        text(lines)
    } else {
        error(500, format!("could not render: {err}"))
    }
}
fn hostname() -> String {
    // HOSTNAME is a shell variable, usually not exported, so read the kernel's name first.
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|h| !h.is_empty()))
        .unwrap_or_else(|| "localhost".into())
}
impl Agent {
    /// Installs a newly fetched program, turning anything it stopped announcing into a withdrawal.
    pub fn install(&mut self, prog: Program) {
        let planned: HashSet<_> = prog.announcements.iter().map(|a| &a.prefix).collect();
        for a in &self.pipe.program.announcements {
            if a.state == "announce" && !planned.contains(&a.prefix) {
                self.retired.insert(
                    a.prefix.clone(),
                    Announcement {
                        state: "withdraw".into(),
                        prepends: 0,
                        reason: "no longer in this node's plan".into(),
                        ..a.clone()
                    },
                );
            }
        }
        self.retired.retain(|prefix, _| !planned.contains(prefix));
        // What the provisioner said about a tunnel stops applying once the tunnel leaves this
        // node's program or is rebuilt between other ends. It rides every heartbeat, so keeping
        // it would let a required tunnel be announced on a report about the one it replaced.
        let old = &self.pipe.program.tunnels;
        self.health.retain(|h| {
            prog.tunnels.iter().any(|t| {
                t.id == h.tunnel_id
                    && old.iter().any(|o| {
                        o.id == t.id
                            && o.local == t.local
                            && o.remote == t.remote
                            && o.key == t.key
                            && o.r#type == t.r#type
                    })
            })
        });
        if let Some(origins) = &mut self.origins {
            origins.retain(&prog);
        }
        self.pipe.load(prog);
        self.installed = true;
    }
    /// This node with the tunnel endpoint the control plane holds for it, which an operator may
    /// have reassigned since the agent registered.
    fn peering_node(&self) -> Node {
        let mut node = self.node.clone();
        if !self.pipe.program.tunnel_src.is_empty() {
            node.tunnel_src = self.pipe.program.tunnel_src.clone();
        }
        node
    }
    fn announcements(&self) -> Vec<Announcement> {
        let mut rows = self.pipe.program.announcements.clone();
        rows.extend(self.retired.values().cloned());
        if !self.next_hop.is_empty() {
            for a in &mut rows {
                a.next_hop = self.next_hop.clone();
            }
        }
        rows
    }
    /// Tells the heartbeat loop when a surge starts, or the mitigation of one of this node's
    /// on-demand tunnels does, so the control plane hears of it now rather than at the next
    /// heartbeat. It tells once per surge: the load has to drop back below the mark before it
    /// tells again.
    fn watch_surge(&mut self, now: i64) {
        let mark = steering::HIGH_WATERMARK * self.node.capacity_pps as f64;
        let surging = self.node.capacity_pps > 0 && self.pipe.surge(now) as f64 >= mark;
        let mitigations = self.pipe.mitigations();
        if surging && !self.surging || mitigations > self.mitigations {
            self.surge.notify_one();
        }
        self.surging = surging;
        self.mitigations = mitigations;
    }
    /// Whether a request carries the agent's local credential.
    fn authorized(&self, headers: &HeaderMap) -> bool {
        let auth = headers
            .get("Authorization")
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.split_once(' '));
        auth.is_some_and(|(scheme, token)| {
            scheme.eq_ignore_ascii_case("Bearer")
                && bool::from(token.as_bytes().ct_eq(self.local_token.as_bytes()))
        })
    }
    /// What the agent's metrics are rendered from.
    fn scraped(&mut self) -> Scraped {
        Scraped {
            report: self.report(),
            announcements: self.announcements(),
            node: self.node.clone(),
            tunnels: self.pipe.program.tunnels.clone(),
            health: self.health.clone(),
        }
    }
    fn report(&mut self) -> Value {
        json!({"node_id":self.node.id,"name":self.node.name,"region":self.node.region,"stats":self.stats(chrono::Utc::now().timestamp_millis()),"reported_at":chrono::Utc::now()})
    }
    /// The datapath's counters, and what this process holds in memory.
    fn stats(&mut self, now: i64) -> Value {
        let mut stats = self.pipe.stats(now);
        if let Some(origins) = &self.origins {
            stats["origin_samples"] = json!(origins.report());
        }
        stats["discovery_capture"] = json!(self.discovery_capture);
        if let Some(inline) = &self.inline_games {
            stats["inline_games"] = json!(inline);
        }
        if now - self.ingress.1 <= 15_000 && !self.ingress.0.is_empty() {
            stats["ingress_counters"] = json!(self.ingress.0);
        }
        if now - self.ingress.1 <= 15_000 && !self.gre_drops.is_empty() {
            stats["gre_drop_counters"] = json!(self.gre_drops);
        }
        stats["resident_bytes"] = json!(runtime::resident_bytes());
        stats
    }
    fn dispatch(&mut self, method: &str, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> Response {
        if uri.path() == "/health" {
            return json_response(
                200,
                json!({"node":self.node.id,"name":self.node.name,"datapath":"asic-tcam+fpga+pfring-zc"}),
            );
        }
        if ![
            "/metrics",
            "/bgp",
            "/tunnels",
            "/sessions",
            "/egress",
            "/reputation",
            "/decide",
        ]
        .contains(&uri.path())
        {
            return error(404, "not found");
        }
        if !self.authorized(headers) {
            return error(401, "missing or invalid bearer token");
        }
        let query: std::collections::HashMap<_, _> = uri
            .query()
            .map(|q| {
                reqwest::Url::parse(&format!("http://local/?{q}"))
                    .unwrap()
                    .query_pairs()
                    .map(|(a, b)| (a.into_owned(), b.into_owned()))
                    .collect()
            })
            .unwrap_or_default();
        let format = query.get("format").map(String::as_str).unwrap_or("");
        let ms = chrono::Utc::now().timestamp_millis();
        match (method, uri.path()) {
            ("GET", "/metrics") => self.scraped().render(),
            ("GET", "/bgp") => {
                let announcements = self.announcements();
                let (commands, err) = match bgp::commands(&announcements, self.local_as) {
                    Ok(v) => (v, String::new()),
                    Err(e) => (vec![], e),
                };
                if format == "exabgp" {
                    return rendered(commands, &err);
                }
                json_response(
                    200,
                    json!({"node":self.node.id,"local_as":self.local_as,"announcements":announcements,"exabgp":commands,"error":err}),
                )
            }
            ("GET", "/tunnels") => {
                if !self.installed {
                    // A provisioner would take an empty answer as "build nothing" and tear down
                    // what the box holds.
                    return error(503, "no program from the control plane yet");
                }
                let prog = &self.pipe.program;
                let built = tunnel::render(prog).and_then(|mut lines| {
                    if let Some(queue) = self.inline_queue {
                        lines.extend(tunnel::inline_commands(prog, queue)?);
                    }
                    Ok(lines)
                });
                let (commands, err) = match built {
                    Ok(v) => (v, String::new()),
                    Err(e) => (vec![], e),
                };
                if format == "iproute2" {
                    return rendered(commands, &err);
                }
                json_response(
                    200,
                    json!({"node":self.node.id,"tunnels":prog.tunnels,"asic":prog.asic,"blackwell":prog.blackwell,"backhaul":prog.backhaul,"pinned":prog.pinned,"tunnel_peers":prog.tunnel_peers,"iproute2":commands,"status":self.health,"error":err}),
                )
            }
            ("POST", "/tunnels") => {
                #[derive(Deserialize)]
                struct Body {
                    tunnels: Vec<TunnelStatus>,
                    #[serde(default)]
                    ingress_counters: Vec<crate::wire::GreCounter>,
                    #[serde(default)]
                    gre_drop_counters: Vec<crate::wire::GreCounter>,
                }
                let body: Body = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => return error(400, e),
                };
                let mut seen = HashSet::new();
                for t in &body.tunnels {
                    if t.tunnel_id.is_empty() {
                        return error(400, "tunnel_id required");
                    }
                    if let Err(e) = tunnel::validate_status(&t.state) {
                        return error(400, e);
                    }
                    if !seen.insert(&t.tunnel_id) {
                        return error(400, format!("duplicate tunnel_id {:?}", t.tunnel_id));
                    }
                }
                self.health = body.tunnels;
                self.ingress = (body.ingress_counters, ms);
                self.gre_drops = body.gre_drop_counters;
                for t in &mut self.health {
                    t.reported_at = chrono::Utc::now();
                }
                self.health.sort_by(|a, b| a.tunnel_id.cmp(&b.tunnel_id));
                json_response(200, json!({"accepted":self.health.len()}))
            }
            ("GET", "/sessions") => {
                let (config, err) = if self.pipe.program.sessions.is_empty() {
                    (vec![], String::new())
                } else {
                    match bgp::session_config(
                        &self.pipe.program.sessions,
                        &self.peering_node(),
                        self.local_as,
                    ) {
                        Ok(v) => (v, String::new()),
                        Err(e) => (vec![], e),
                    }
                };
                if format == "bird" {
                    return rendered(config, &err);
                }
                json_response(
                    200,
                    json!({"node":self.node.id,"sessions":self.pipe.program.sessions,"bird":config,"error":err}),
                )
            }
            ("GET", "/reputation") => {
                let limit = match query.get("limit") {
                    Some(s) => match s.parse::<usize>() {
                        Ok(n) if n > 0 => n,
                        _ => return error(400, "limit must be a positive number"),
                    },
                    None => 100,
                };
                json_response(
                    200,
                    json!({"node":self.node.id,"stats":self.pipe.reputation.stats(ms),"sources":self.pipe.reputation.sources(limit,ms)}),
                )
            }
            ("POST", "/reputation") => {
                #[derive(Deserialize)]
                struct Body {
                    release: Vec<String>,
                }
                let body: Body = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => return error(400, e),
                };
                if body.release.is_empty() {
                    return error(400, "release requires at least one source address");
                }
                let released = body
                    .release
                    .iter()
                    .filter(|src| self.pipe.reputation.release(src, ms))
                    .count();
                json_response(200, json!({"released":released}))
            }
            ("POST", path @ ("/decide" | "/egress")) => {
                let flow: Flow = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => return error(400, e),
                };
                if let Err(e) = ml::validate_flow(&flow) {
                    return error(400, e);
                }
                if path == "/egress" {
                    self.pipe.observe_return(&flow, ms);
                    json_response(200, json!({"observed":true}))
                } else {
                    let mut d = self.pipe.decide(&flow, ms);
                    d.node_id = self.node.id.clone();
                    self.watch_surge(ms);
                    json_response(200, serde_json::to_value(d).unwrap())
                }
            }
            (_, "/tunnels" | "/reputation") => error(405, "GET or POST required"),
            (_, "/decide" | "/egress") => error(405, "POST required"),
            _ => error(405, "GET required"),
        }
    }
}
/// What the agent's metrics are rendered from, taken under its lock. Rendering them needs
/// nothing the datapath does, so it happens after the lock is let go.
struct Scraped {
    report: Value,
    announcements: Vec<Announcement>,
    node: Node,
    tunnels: Vec<NodeTunnel>,
    health: Vec<TunnelStatus>,
}
impl Scraped {
    fn render(self) -> Response {
        let mut m = Metrics::new();
        m.reports(&[self.report], chrono::Utc::now().timestamp_millis());
        m.announcements(&self.announcements);
        m.tunnels(&self.node, &self.tunnels, &self.health);
        match m.render() {
            Ok(v) => ([("Content-Type", crate::metrics::CONTENT_TYPE)], v).into_response(),
            Err(e) => error(500, e),
        }
    }
}
async fn handler(
    State(s): State<Shared>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    tokio::task::spawn_blocking(move || {
        if method == Method::GET && uri.path() == "/metrics" {
            let scraped = {
                let mut a = locked(&s);
                if !a.authorized(&headers) {
                    return error(401, "missing or invalid bearer token");
                }
                a.scraped()
            };
            return scraped.render();
        }
        locked(&s).dispatch(method.as_str(), &uri, &headers, &body)
    })
    .await
    .unwrap_or_else(|_| error(500, "request worker failed"))
}
#[derive(Deserialize)]
struct Enrollment {
    node: Node,
    token: String,
}
async fn enroll(
    client: &reqwest::Client,
    api: &str,
    token: &str,
    node: &Node,
) -> Result<Enrollment> {
    let r = client
        .post(format!("{api}/v1/nodes/register"))
        .bearer_auth(token)
        .json(node)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!(
            "registration: {} {}",
            r.status(),
            r.text().await.unwrap_or_default()
        ));
    }
    r.json().await.map_err(|e| e.to_string())
}
async fn fetch<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
    token: &str,
) -> Result<T> {
    fetch_with(client, url, token, &[]).await
}
async fn fetch_with<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    query: &[(&str, &str)],
) -> Result<T> {
    let r = client
        .get(url)
        .query(query)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("fetch: {}", r.status()));
    }
    r.json().await.map_err(|e| e.to_string())
}
/// How long a request for this node's program waits at the control plane for a new one.
const PROGRAM_WAIT: Duration = Duration::from_secs(20);
/// The least time between two heartbeats that surges call for, however often they start.
const SURGE_GAP: Duration = Duration::from_secs(1);
/// Keeps the node on the program the control plane last compiled for it. Each request waits at
/// the control plane until the program differs from the one installed, so a new one is installed
/// as soon as it is compiled rather than at the next poll.
async fn programs(s: Shared, client: reqwest::Client, api: String) {
    loop {
        let (id, token, since) = {
            let a = locked(&s);
            let since = if a.installed {
                let at = a.pipe.program.compiled_at;
                at.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
            } else {
                String::new()
            };
            (a.node.id.clone(), a.token.clone(), since)
        };
        let asked = tokio::time::Instant::now();
        let wait = format!("{}s", PROGRAM_WAIT.as_secs());
        let url = format!("{api}/v1/nodes/{id}/program");
        let query = [("wait", wait.as_str()), ("since", since.as_str())];
        let installed = match fetch_with::<Program>(&client, &url, &token, &query).await {
            Ok(prog) => {
                let mut a = locked(&s);
                // A program fetched for the id this node had before it enrolled again is not its own.
                let new = a.node.id == id
                    && (prog.policy_id != a.pipe.program.policy_id
                        || prog.version != a.pipe.program.version
                        || prog.compiled_at != a.pipe.program.compiled_at);
                if new {
                    a.install(prog);
                }
                new
            }
            Err(_) => false,
        };
        // Nothing new is a wait that ran out, a failure, or a control plane that answers at once.
        // Counted from when the request went out, the pause lets the first ask again straight
        // away, and keeps the others from asking in a tight loop.
        if !installed {
            tokio::time::sleep_until(asked + runtime::jitter(Duration::from_secs(2))).await;
        }
    }
}
fn gre_counters(targets: &[(String, String)]) -> Vec<crate::wire::GreCounter> {
    use std::{fs, path::Path};
    if targets.is_empty() {
        return Vec::new();
    }
    let Ok(boot) = fs::read_to_string("/proc/sys/kernel/random/boot_id") else {
        return Vec::new();
    };
    targets
        .iter()
        .filter_map(|(prefix, interface)| {
            let path = Path::new("/sys/class/net").join(interface);
            let read = |key| {
                fs::read_to_string(path.join(key))
                    .ok()?
                    .trim()
                    .parse::<u64>()
                    .ok()
            };
            let index = read("ifindex")?;
            let packets = read("statistics/tx_packets")?;
            let bytes = read("statistics/tx_bytes")?;
            if read("ifindex")? != index {
                return None;
            }
            Some(crate::wire::GreCounter {
                prefix: prefix.clone(),
                generation: format!("{}:{interface}:{index}", boot.trim()),
                packets,
                bytes,
            })
        })
        .collect()
}

fn idle_agent(state: &Shared) -> Option<MutexGuard<'_, Agent>> {
    match state.try_lock() {
        Ok(agent) => Some(agent),
        Err(std::sync::TryLockError::Poisoned(poison)) => Some(poison.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
}

/// Verdicts for a batch of queued packets, judged under one hold of the agent's lock. A packet
/// that could not be read, or that is not the agent's to judge until a program is installed,
/// is accepted.
fn judge_inline(
    state: &Shared,
    flows: &mut [Option<crate::model::Flow>],
    now: i64,
) -> Vec<crate::inline::Verdict> {
    use crate::inline::Verdict;
    let mut agent = locked(state);
    if !agent.installed {
        return vec![Verdict::Accept; flows.len()];
    }
    flows
        .iter_mut()
        .map(|f| {
            let Some(f) = f else {
                return Verdict::Accept;
            };
            // Left rewritten for the caller, which sources a challenge from the public address.
            agent.pipe.forwarded_destination(f);
            let d = agent.pipe.inline_game(f, now);
            if d.action == "drop"
                && agent
                    .origins
                    .as_mut()
                    .is_some_and(|origins| origins.select(now))
            {
                if let Some(prefix) = agent.pipe.origin_prefix(&f.dst_ip) {
                    if let Some(origins) = &mut agent.origins {
                        origins.observe_drop(&prefix, &f.src_ip);
                    }
                }
            }
            match d.action.as_str() {
                "drop" => Verdict::Drop,
                "challenge" if !d.reply.is_empty() => Verdict::Challenge(d.reply),
                "challenge" => Verdict::Drop,
                _ => Verdict::Accept,
            }
        })
        .collect()
}

async fn capture_discovery(state: Shared, interface: String) {
    use crate::discovery_capture::{Socket, Status, BATCH, PACKET_MAX};
    let mut status = Status::default();
    let mut bytes = vec![0u8; PACKET_MAX];
    let mut socket: Option<Socket> = None;
    let mut refresh_in = 0u8;
    let mut timer = tokio::time::interval(Duration::from_millis(100));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! { _ = timer.tick() => {}, _ = runtime::stopping() => return }
        if refresh_in == 0 {
            refresh_in = 20;
            if socket.as_ref().is_some_and(|s| !s.current(&interface)) {
                socket = None;
            }
            if socket.is_none() {
                match Socket::open(&interface) {
                    Ok(opened) => {
                        socket = Some(opened);
                        status.error = None;
                    }
                    Err(error) => {
                        status.error = Some(error.to_string());
                    }
                }
            }
            status.active = socket.is_some();
            if let Some(s) = &socket {
                match s.dropped() {
                    Ok(dropped) => {
                        status.kernel_dropped = status.kernel_dropped.saturating_add(dropped)
                    }
                    Err(error) => status.error = Some(error.to_string()),
                }
            }
        }
        refresh_in -= 1;
        if let Some(s) = &socket {
            for _ in 0..BATCH {
                match s.receive(&mut bytes) {
                    Ok(Some((length, direction))) => {
                        status.packets = status.packets.saturating_add(1);
                        let now = chrono::Utc::now().timestamp_millis();
                        status.last_packet_ms = Some(now);
                        if length > bytes.len() {
                            status.invalid = status.invalid.saturating_add(1);
                            continue;
                        }
                        let Some(direction) = direction else {
                            status.ignored = status.ignored.saturating_add(1);
                            continue;
                        };
                        if let Some(mut agent) = idle_agent(&state) {
                            match agent.pipe.observe_discovery_packet(
                                &interface,
                                direction,
                                &bytes[..length],
                                now,
                            ) {
                                Some(true) => status.observed = status.observed.saturating_add(1),
                                Some(false) => status.ignored = status.ignored.saturating_add(1),
                                None => status.invalid = status.invalid.saturating_add(1),
                            }
                        } else {
                            status.busy = status.busy.saturating_add(1);
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        status.active = false;
                        status.error = Some(error.to_string());
                        socket = None;
                        break;
                    }
                }
            }
        }
        if let Some(mut agent) = idle_agent(&state) {
            agent
                .discovery_capture
                .insert(interface.clone(), status.clone());
        }
    }
}

pub async fn run() -> Result<()> {
    let f = Flags::parse(&[
        ("api", "http://127.0.0.1:8080"),
        ("name", "scrub-a"),
        ("region", "iad"),
        ("capacity", "40"),
        ("capacity-pps", "0"),
        ("listen", "127.0.0.1:9091"),
        ("advertise", ""),
        ("local-as", "0"),
        ("bgp-next-hop", ""),
        ("tunnel-src", ""),
        ("tls-cert", ""),
        ("tls-key", ""),
        ("ca", ""),
        ("insecure", "false"),
        ("discovery-interfaces", ""),
        ("inline-queue", ""),
        ("origin-country-db", ""),
        ("origin-country-provider", "custom"),
        ("origin-longitude", ""),
        ("origin-latitude", ""),
        ("origin-label", ""),
    ])?;
    let inline_queue = crate::inline::queue_number(f.get("inline-queue"))?;
    if !cfg!(target_os = "linux") && inline_queue.is_some() {
        return Err("inline game-filter enforcement requires Linux".into());
    }
    let location = crate::origins::Location::parse(
        f.get("origin-longitude"),
        f.get("origin-latitude"),
        f.get("origin-label"),
    )?;
    let origins = if f.get("origin-country-db").is_empty() {
        if location.is_some() {
            return Err("origin location requires an origin-country-db".into());
        }
        None
    } else {
        if inline_queue.is_none() {
            return Err("origin country sampling requires inline-queue".into());
        }
        Some(crate::origins::Sampler::open(
            f.get("origin-country-db"),
            f.get("origin-country-provider"),
            location,
        )?)
    };
    let discovery_interfaces = crate::discovery_capture::interfaces(f.get("discovery-interfaces"))?;
    if !cfg!(target_os = "linux") && !discovery_interfaces.is_empty() {
        return Err("discovery capture requires Linux".into());
    }
    let enroll_token = runtime::required_env("SCRUBLINE_ENROLL_TOKEN")?;
    let local_token = runtime::required_env("SCRUBLINE_NODE_API_TOKEN")?;
    let api = f.get("api").trim_end_matches('/').to_owned();
    let client = runtime::client(f.get("ca"), Duration::from_secs(5))?;
    let local_as = f.integer("local-as")?;
    if !(0..=u32::MAX as i64).contains(&local_as) {
        return Err("local-as out of range".into());
    }
    let next_hop = f.get("bgp-next-hop").to_string();
    if !next_hop.is_empty() {
        next_hop
            .parse::<std::net::IpAddr>()
            .map_err(|e| e.to_string())?;
    }
    let advertise = if !f.get("advertise").is_empty() {
        f.get("advertise").to_owned()
    } else {
        let listen = f.get("listen");
        if listen.starts_with("0.0.0.0:") || listen.starts_with("[::]:") {
            format!("{}:{}", hostname(), listen.rsplit(':').next().unwrap())
        } else {
            listen.into()
        }
    };
    let host = advertise
        .rsplit_once(':')
        .map_or(advertise.as_str(), |(h, _)| h)
        .trim_matches(['[', ']']);
    if next_hop.is_empty() && host.parse::<std::net::IpAddr>().is_err() {
        eprintln!(
            "warning: advertise host {host:?} is not an IP address, so announcements carry no next hop; pass -bgp-next-hop"
        );
    }
    let desired = Node {
        name: f.get("name").into(),
        region: f.get("region").into(),
        capacity_gbps: f.float("capacity")?,
        capacity_pps: f.integer("capacity-pps")?,
        advertise,
        tunnel_src: f.get("tunnel-src").into(),
        backends: vec!["asic".into(), "fpga".into(), "zc".into()],
        ..Default::default()
    };
    crate::validation::node(&desired)?;
    let mut registered = None;
    for attempt in 1..=20 {
        match enroll(&client, &api, &enroll_token, &desired).await {
            Ok(v) => {
                registered = Some(v);
                break;
            }
            Err(e) => {
                if attempt == 20 {
                    return Err(e);
                }
                eprintln!("register: {e}");
                tokio::time::sleep(Duration::from_millis((attempt * 500).min(5000))).await;
            }
        }
    }
    let reg = registered.unwrap();
    let surge = Arc::new(tokio::sync::Notify::new());
    let state = Arc::new(Mutex::new(Agent {
        pipe: Pipeline::new(Program {
            node_id: reg.node.id.clone(),
            ..Default::default()
        }),
        node: reg.node,
        local_token,
        health: vec![],
        ingress: Default::default(),
        gre_drops: Vec::new(),
        local_as,
        next_hop,
        retired: BTreeMap::new(),
        installed: false,
        token: reg.token,
        surge: surge.clone(),
        surging: false,
        mitigations: 0,
        discovery_capture: discovery_interfaces
            .iter()
            .map(|name| (name.clone(), Default::default()))
            .collect(),
        inline_queue,
        origins,
        inline_games: inline_queue.map(|queue| crate::inline::Status {
            queue,
            ..Default::default()
        }),
    }));
    #[cfg(target_os = "linux")]
    if let Some(queue) = inline_queue {
        let judging = state.clone();
        let reporting = state.clone();
        std::thread::Builder::new()
            .name(format!("inline-queue-{queue}"))
            .spawn(move || {
                crate::inline::run(
                    queue,
                    |flows, now| judge_inline(&judging, flows, now),
                    |status| locked(&reporting).inline_games = Some(status.clone()),
                )
            })
            .map_err(|e| format!("starting the inline queue reader: {e}"))?;
    }
    for interface in discovery_interfaces {
        tokio::spawn(capture_discovery(state.clone(), interface));
    }
    let waiting = runtime::client(f.get("ca"), PROGRAM_WAIT + Duration::from_secs(10))?;
    tokio::spawn(programs(state.clone(), waiting, api.clone()));
    let s = state.clone();
    tokio::spawn(async move {
        let mut surged: Option<tokio::time::Instant> = None;
        loop {
            let (id, mut token, mut stats, health, targets) = {
                let mut a = locked(&s);
                let now = chrono::Utc::now().timestamp_millis();
                // A surge that has passed lets the next one wake this loop again.
                a.watch_surge(now);
                let targets: Vec<(String, String)> = tunnel::gre_counter_targets(&a.pipe.program)
                    .map(|(prefix, interface)| (prefix.to_owned(), interface.to_owned()))
                    .collect();
                (
                    a.node.id.clone(),
                    a.token.clone(),
                    a.stats(now),
                    a.health.clone(),
                    targets,
                )
            };
            let (routed_ipv4, counters) = tokio::task::spawn_blocking(move || {
                (discover_routed_ipv4(), gre_counters(&targets))
            })
            .await
            .unwrap_or_default();
            if !counters.is_empty() {
                stats["gre_counters"] = json!(counters);
            }
            let heartbeat = client
                .post(format!("{api}/v1/nodes/{id}/heartbeat"))
                .bearer_auth(&token)
                .json(&json!({"stats":stats,"tunnels":health,"routed_ipv4":routed_ipv4}))
                .send()
                .await;
            match heartbeat {
                Ok(r) if r.status().as_u16() == 401 || r.status().as_u16() == 404 => {
                    match enroll(&client, &api, &enroll_token, &desired).await {
                        Ok(reg) => {
                            token = reg.token;
                            let mut a = locked(&s);
                            a.token = token.clone();
                            a.node = reg.node;
                        }
                        Err(e) => eprintln!("re-enroll: {e}"),
                    }
                }
                Ok(r) if !r.status().is_success() => eprintln!("heartbeat: {}", r.status()),
                Err(e) => eprintln!("heartbeat: {e}"),
                _ => {}
            }
            if let Ok(model) =
                fetch::<ml::Model>(&client, &format!("{api}/v1/ml/model"), &token).await
            {
                let mut a = locked(&s);
                if model.usable() {
                    a.pipe.model = model;
                } else if model.withdrawn {
                    a.pipe.model = ml::Model::default();
                }
            }
            // The next heartbeat is due in about two seconds, or as soon as a surge starts, though
            // no sooner than SURGE_GAP after the last one a surge called for.
            tokio::select! {
                _ = tokio::time::sleep(runtime::jitter(Duration::from_secs(2))) => {}
                _ = surge.notified() => {
                    if let Some(at) = surged {
                        tokio::time::sleep_until(at + SURGE_GAP).await;
                    }
                    surged = Some(tokio::time::Instant::now());
                }
            }
        }
    });
    let router = Router::new()
        .route("/health", any(handler))
        .route("/metrics", any(handler))
        .route("/bgp", any(handler))
        .route("/tunnels", any(handler))
        .route("/sessions", any(handler))
        .route("/egress", any(handler))
        .route("/reputation", any(handler))
        .route("/decide", any(handler))
        .fallback(handler)
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(axum::middleware::from_fn_with_state(
            runtime::Bodies::new(BODY_BUDGET, BODY_LIMIT),
            runtime::bounded,
        ))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(60),
        ))
        .with_state(state);
    runtime::serve(
        router,
        f.get("listen"),
        f.get("tls-cert"),
        f.get("tls-key"),
        f.boolean("insecure")?,
        CONNECTIONS,
    )
    .await
}
/// The most a request to the agent may carry: a flow, a packet and its payload fit many times over.
pub const BODY_LIMIT: usize = 1 << 20;
/// What the bodies of requests to the agent may hold between them.
pub const BODY_BUDGET: usize = 64 << 20;
/// How many connections the agent holds open: its API serves this server's own tools, the
/// datapath and a metrics scraper.
pub const CONNECTIONS: usize = 1024;
#[cfg(test)]
mod tests {
    #[test]
    fn routed_inventory_needs_proxy_arp_and_a_reserved_discard_route() {
        let ne = json!([{"dst":"133.1.2.3"},{"dst":"133.1.2.5"},{"dst":"133.1.2.6"}]);
        let rt = json!([
            {"type":"blackhole","dst":"133.1.2.3","metric":42760},
            {"type":"blackhole","dst":"133.1.2.4","metric":42760},
            {"type":"blackhole","dst":"133.1.2.5","metric":100},
            {"type":"blackhole","dst":"133.1.2.0/24","metric":42760},
            {"type":"unicast","dst":"133.1.2.6","metric":42760}
        ]);
        assert_eq!(
            super::ipv4_inventory(ne.as_array().unwrap(), rt.as_array().unwrap()),
            ["133.1.2.3".parse::<std::net::Ipv4Addr>().unwrap()]
        );
    }

    use super::*;
    fn agent(announcements: Vec<Announcement>) -> Agent {
        Agent {
            node: Node {
                id: "n".into(),
                ..Default::default()
            },
            pipe: Pipeline::new(Program {
                announcements,
                ..Default::default()
            }),
            local_token: "local".into(),
            health: vec![],
            ingress: Default::default(),
            gre_drops: Vec::new(),
            local_as: 0,
            next_hop: String::new(),
            retired: BTreeMap::new(),
            installed: false,
            token: String::new(),
            surge: Arc::new(tokio::sync::Notify::new()),
            surging: false,
            mitigations: 0,
            discovery_capture: BTreeMap::new(),
            inline_queue: None,
            inline_games: None,
            origins: None,
        }
    }
    fn row(prefix: &str, prepends: i64) -> Announcement {
        Announcement {
            prefix: prefix.into(),
            node_id: "n".into(),
            state: "announce".into(),
            prepends,
            ..Default::default()
        }
    }
    fn call(a: &mut Agent, method: &str, uri: &str, body: &[u8]) -> u16 {
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", "Bearer local".parse().unwrap());
        a.dispatch(method, &uri.parse().unwrap(), &headers, body)
            .status()
            .as_u16()
    }
    #[test]
    fn a_request_that_panics_does_not_take_the_node_with_it() {
        let shared = Arc::new(Mutex::new(agent(vec![])));
        let held = shared.clone();
        let _ = std::thread::spawn(move || {
            let _a = held.lock().unwrap();
            panic!("a packet that trips a bug");
        })
        .join();
        assert!(shared.is_poisoned());
        let body = br#"{"dst_ip":"203.0.113.10","proto":"udp","dport":19132,"pps":1}"#;
        assert_eq!(call(&mut locked(&shared), "POST", "/decide", body), 200);
        assert!(!shared.is_poisoned());
    }
    #[test]
    fn prefixes_leaving_the_plan_are_withdrawn() {
        let mut a = agent(vec![row("203.0.113.0/24", 0), row("203.0.114.10/32", 0)]);
        a.install(Program {
            announcements: vec![row("203.0.113.0/24", 0)],
            ..Default::default()
        });
        let withdrawn: Vec<_> = a
            .announcements()
            .into_iter()
            .filter(|r| r.state == "withdraw")
            .map(|r| r.prefix)
            .collect();
        assert_eq!(withdrawn, ["203.0.114.10/32"]);
        a.install(Program {
            announcements: vec![row("203.0.113.0/24", 0), row("203.0.114.10/32", 0)],
            ..Default::default()
        });
        assert!(a.announcements().iter().all(|r| r.state == "announce"));
    }
    #[test]
    fn text_formats_fail_loudly_when_they_cannot_render() {
        let mut a = agent(vec![row("203.0.113.0/24", 2)]);
        assert_eq!(call(&mut a, "GET", "/bgp?format=exabgp", b""), 500);
        a.local_as = 64512;
        assert_eq!(call(&mut a, "GET", "/bgp?format=exabgp", b""), 200);
    }
    #[test]
    fn tunnels_wait_for_the_first_program() {
        let mut a = agent(vec![]);
        assert_eq!(call(&mut a, "GET", "/tunnels", b""), 503);
        assert_eq!(call(&mut a, "GET", "/tunnels?format=iproute2", b""), 503);
        a.install(Program::default());
        assert_eq!(call(&mut a, "GET", "/tunnels", b""), 200);
    }
    #[tokio::test]
    async fn a_surge_wakes_the_heartbeat_loop_once() {
        let mut a = agent(vec![]);
        a.node.capacity_pps = 10_000;
        a.install(Program {
            prefixes: vec!["203.0.113.0/24".into()],
            ..Default::default()
        });
        let flow = |pps: i64| {
            let f = json!({"src_ip":"192.0.2.1","dst_ip":"203.0.113.10","proto":"udp","dport":443,"pps":pps});
            serde_json::to_vec(&f).unwrap()
        };
        let woken = |a: &Agent| {
            let surge = a.surge.clone();
            async move {
                tokio::time::timeout(Duration::from_millis(50), surge.notified())
                    .await
                    .is_ok()
            }
        };
        // 7,000 pps over the last second is under the 80% mark, and 9,000 past it.
        assert_eq!(call(&mut a, "POST", "/decide", &flow(7000)), 200);
        assert!(!woken(&a).await);
        assert_eq!(call(&mut a, "POST", "/decide", &flow(2000)), 200);
        assert!(woken(&a).await);
        assert_eq!(call(&mut a, "POST", "/decide", &flow(2000)), 200);
        assert!(!woken(&a).await, "once per surge");
        // Once the load has dropped back, the next surge wakes it again.
        a.watch_surge(chrono::Utc::now().timestamp_millis() + 3000);
        assert_eq!(call(&mut a, "POST", "/decide", &flow(1)), 200);
        assert!(woken(&a).await);
    }
    #[tokio::test]
    async fn a_tunnel_starting_its_mitigation_wakes_the_heartbeat_loop() {
        let mut a = agent(vec![]);
        a.install(Program {
            prefixes: vec!["203.0.113.0/24".into()],
            tunnels: vec![NodeTunnel {
                id: "northwind".into(),
                prefixes: vec!["203.0.113.0/24".into()],
                mitigation: "on_demand".into(),
                attack_pps: 100,
                attack_kbps: 1_000_000,
                ..Default::default()
            }],
            ..Default::default()
        });
        let flow = |pps: i64| {
            let f = json!({"src_ip":"192.0.2.1","dst_ip":"203.0.113.10","proto":"udp","dport":443,"pps":pps});
            serde_json::to_vec(&f).unwrap()
        };
        let surge = a.surge.clone();
        let woken = || async {
            tokio::time::timeout(Duration::from_millis(50), surge.notified())
                .await
                .is_ok()
        };
        assert_eq!(call(&mut a, "POST", "/decide", &flow(10)), 200);
        assert!(!woken().await);
        assert_eq!(call(&mut a, "POST", "/decide", &flow(200)), 200);
        assert!(woken().await, "the control plane hears of it at once");
        assert_eq!(call(&mut a, "POST", "/decide", &flow(200)), 200);
        assert!(!woken().await, "once per mitigation");
    }
    #[test]
    fn duplicate_tunnel_reports_are_refused() {
        let mut a = agent(vec![]);
        let twice =
            br#"{"tunnels":[{"tunnel_id":"t","state":"up"},{"tunnel_id":"t","state":"down"}]}"#;
        assert_eq!(call(&mut a, "POST", "/tunnels", twice), 400);
    }
    #[test]
    fn reports_about_tunnels_that_left_or_were_rebuilt_are_dropped() {
        let tunnel = |id: &str, remote: &str| NodeTunnel {
            id: id.into(),
            local: "192.0.2.1".into(),
            remote: remote.into(),
            r#type: "gre".into(),
            ..Default::default()
        };
        let program = |tunnels| Program {
            tunnels,
            ..Default::default()
        };
        let mut a = agent(vec![]);
        a.install(program(vec![
            tunnel("kept", "198.51.100.1"),
            tunnel("moved", "198.51.100.2"),
            tunnel("gone", "198.51.100.3"),
        ]));
        let up = br#"{"tunnels":[{"tunnel_id":"kept","state":"up"},{"tunnel_id":"moved","state":"up"},{"tunnel_id":"gone","state":"up"}]}"#;
        assert_eq!(call(&mut a, "POST", "/tunnels", up), 200);
        a.install(program(vec![
            tunnel("kept", "198.51.100.1"),
            tunnel("moved", "198.51.100.9"),
        ]));
        let left: Vec<_> = a.health.iter().map(|h| h.tunnel_id.as_str()).collect();
        assert_eq!(left, ["kept"]);
    }
    #[test]
    fn sessions_peer_from_the_endpoint_the_control_plane_holds() {
        let mut a = agent(vec![]);
        a.node.tunnel_src = "192.0.2.9".into();
        assert_eq!(a.peering_node().tunnel_src, "192.0.2.9");
        a.install(Program {
            tunnel_src: "192.0.2.1".into(),
            ..Default::default()
        });
        assert_eq!(a.peering_node().tunnel_src, "192.0.2.1");
    }
    #[tokio::test]
    async fn the_agent_reports_the_memory_it_holds() {
        let mut a = agent(vec![]);
        assert!(
            runtime::resident_bytes() > 0,
            "this process has a resident set"
        );
        assert!(a.stats(0)["resident_bytes"].as_u64() > Some(0));
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", "Bearer local".parse().unwrap());
        let resp = a.dispatch("GET", &"/metrics".parse().unwrap(), &headers, b"");
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        let held = text
            .lines()
            .find(|l| l.starts_with("scrubline_resident_bytes{"))
            .and_then(|l| l.rsplit(' ').next()?.parse::<f64>().ok());
        assert!(held > Some(0.0), "{text}");
    }
    #[tokio::test]
    async fn tunnels_render_the_reply_path_after_the_tunnel() {
        let mut a = agent(vec![]);
        a.install(Program {
            tunnels: vec![NodeTunnel {
                id: "northwind".into(),
                r#type: "gre".into(),
                local: "192.0.2.1".into(),
                remote: "198.51.100.1".into(),
                prefixes: vec!["203.0.113.0/24".into()],
                mtu: 1476,
                mss_clamp: 1436,
                rate_kbps: 833333,
                ..Default::default()
            }],
            tunnel_peers: vec!["198.51.100.1".into()],
            ..Default::default()
        });
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", "Bearer local".parse().unwrap());
        let uri = "/tunnels?format=iproute2".parse().unwrap();
        let resp = a.dispatch("GET", &uri, &headers, b"");
        assert_eq!(resp.status().as_u16(), 200);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(
            lines,
            [
                "ip link add scr-northwind type gre local 192.0.2.1 remote 198.51.100.1",
                "ip link set scr-northwind mtu 1476 up",
                "ip route replace 203.0.113.0/24 dev scr-northwind",
                "nft add rule inet scrubline forward oifname \"scr-northwind\" tcp flags syn tcp option maxseg size set 1436",
                "nft add rule inet scrubline forward iifname \"scr-northwind\" ip saddr != { 203.0.113.0/24 } drop",
                "nft add rule inet scrubline forward iifname \"scr-northwind\" meta nfproto ipv6 drop",
                "nft add rule inet scrubline forward iifname \"scr-northwind\" tcp flags syn tcp option maxseg size set 1436",
                "nft add rule inet scrubline input meta l4proto { 47, 4 } ip saddr != { 198.51.100.1 } drop",
                "nft add rule inet scrubline input meta nfproto ipv6 meta l4proto { 47, 4 } drop",
                "tc qdisc replace dev scr-northwind root handle 1: tbf rate 833333kbit burst 1041666 latency 5ms",
                "tc qdisc replace dev scr-northwind parent 1:1 handle 10: fq_codel memory_limit 10416662",
            ]
        );
    }
    #[tokio::test]
    async fn missing_capture_interfaces_are_reported_without_stopping_the_agent() {
        let state = Arc::new(Mutex::new(agent(Vec::new())));
        let task = tokio::spawn(capture_discovery(state.clone(), "scr-absent-test".into()));
        tokio::time::sleep(Duration::from_millis(150)).await;
        {
            let agent = locked(&state);
            let status = agent.discovery_capture.get("scr-absent-test").unwrap();
            assert!(!status.active);
            assert!(status.error.is_some());
            assert_eq!(status.observed, 0);
        }
        task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires an isolated network namespace with documentation addresses on lo"]
    async fn capture_task_feeds_real_packets_and_reports_status() {
        use crate::model::NodeTunnel;
        use std::net::UdpSocket;
        let mut fixture = agent(Vec::new());
        fixture.pipe = Pipeline::new(Program {
            prefixes: vec!["203.0.113.10/32".into()],
            tunnels: vec![NodeTunnel {
                interface: "lo".into(),
                prefixes: vec!["203.0.113.10/32".into()],
                ..Default::default()
            }],
            ..Default::default()
        });
        let state = Arc::new(Mutex::new(fixture));
        let task = tokio::spawn(capture_discovery(state.clone(), "lo".into()));
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(locked(&state).discovery_capture["lo"].active);
        let client = UdpSocket::bind("192.0.2.10:0").unwrap();
        let server = UdpSocket::bind("203.0.113.10:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut buffer = [0u8; 128];
        for _ in 0..2 {
            client
                .send_to(
                    b"\xff\xff\xff\xffTSource Engine Query\0",
                    server.local_addr().unwrap(),
                )
                .unwrap();
            let (_, from) = server.recv_from(&mut buffer).unwrap();
            server.send_to(b"\xff\xff\xff\xffA1234", from).unwrap();
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let stats = locked(&state).stats(chrono::Utc::now().timestamp_millis());
        assert_eq!(stats["discovered_ports"][0]["protocol"], "a2s");
        assert_eq!(stats["discovered_ports"][0]["confirmations"], 2);
        assert!(
            stats["discovery_capture"]["lo"]["observed"]
                .as_u64()
                .unwrap()
                >= 4
        );
        assert_eq!(stats["decisions"], 0);
        task.abort();
    }
    #[test]
    fn simulated_decisions_never_enter_the_country_sampler() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let path = root.join("tests/data/GeoIP2-Country-Test.mmdb");
        let path = if path.exists() {
            path
        } else {
            root.join("../tests/data/GeoIP2-Country-Test.mmdb")
        };
        let mut a = agent(vec![]);
        a.origins =
            Some(crate::origins::Sampler::open(path.to_str().unwrap(), "maxmind", None).unwrap());
        a.install(Program {
            prefixes: vec!["203.0.113.0/24".into()],
            ..Default::default()
        });
        let body = br#"{"src_ip":"81.2.69.160","dst_ip":"203.0.113.10","proto":"udp","dport":19132,"pps":1000000}"#;
        for _ in 0..200 {
            assert_eq!(call(&mut a, "POST", "/decide", body), 200);
        }
        assert!(a.origins.as_ref().unwrap().report().prefixes.is_empty());
    }
    #[test]
    fn inline_callback_samples_only_real_parsed_drop_decisions() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let path = root.join("tests/data/GeoIP2-Country-Test.mmdb");
        let path = if path.exists() {
            path
        } else {
            root.join("../tests/data/GeoIP2-Country-Test.mmdb")
        };
        let mut a = agent(vec![]);
        let mut sampler =
            crate::origins::Sampler::open(path.to_str().unwrap(), "maxmind", None).unwrap();
        sampler.test_seed(71);
        a.origins = Some(sampler);
        a.install(Program {
            prefixes: vec!["203.0.113.20/32".into()],
            games: vec![GameFilter {
                id: "game".into(),
                profile: "raknet".into(),
                proto: "udp".into(),
                dst_cidr: "203.0.113.20/32".into(),
                dport: 19132,
                ..Default::default()
            }],
            ..Default::default()
        });
        let mut packet = vec![0u8; 29];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&29u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[81, 2, 69, 160]);
        packet[16..20].copy_from_slice(&[203, 0, 113, 20]);
        packet[20..22].copy_from_slice(&45000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&19132u16.to_be_bytes());
        packet[24..26].copy_from_slice(&9u16.to_be_bytes());
        packet[28] = 0xff;
        let mut sum: u32 = packet[..20]
            .chunks_exact(2)
            .map(|bytes| u32::from(u16::from_be_bytes([bytes[0], bytes[1]])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        packet[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        let flow = crate::inline::flow(&packet).unwrap();
        let mut outside = flow.clone();
        outside.dst_ip = "198.51.100.1".into();
        let state = Arc::new(Mutex::new(a));
        assert_eq!(
            judge_inline(&state, &mut [None, Some(outside)], 1000),
            vec![crate::inline::Verdict::Accept; 2]
        );
        assert!(locked(&state)
            .origins
            .as_ref()
            .unwrap()
            .report()
            .prefixes
            .is_empty());
        let verdicts = judge_inline(&state, &mut vec![Some(flow); 1024], 1000);
        assert!(verdicts
            .iter()
            .all(|verdict| *verdict == crate::inline::Verdict::Drop));
        let report = locked(&state).origins.as_ref().unwrap().report();
        assert!(report.prefixes[0].countries["GB"] > 0);
        assert!(report.prefixes[0].countries["GB"] < 1024);
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("81.2.69.160"));
    }
}
