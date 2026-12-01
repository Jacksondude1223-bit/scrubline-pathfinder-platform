//! Everything a policy can turn on, on one node at once: the rules on all three stages, the game
//! filters and their HTTP rules, the classifiers, reputation and the penalty box, return-traffic
//! lockdown, every kind of tunnel, customer BGP and on-demand mitigation. The policy is
//! configs/policy.everything.json, deployed through the API, and each test drives the pipeline
//! the node runs from its program, or reads back what the node renders and reports.
use pathfinder::{
    api::{Api, Shared},
    bgp, guards, ml,
    model::*,
    pipeline::Pipeline,
    provision,
    store::Store,
    telemetry::Metrics,
    tunnel,
};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
const OP: &str = "test-operator";
const ENROLL: &str = "test-enroll";
const T0: i64 = 1767225600000;
fn serve() -> String {
    let state: Shared = Arc::new(Mutex::new(Api::new(
        Store::open("").unwrap(),
        OP.into(),
        ENROLL.into(),
        "primary".into(),
    )));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(listener, Api::router(state)).await.unwrap();
            });
    });
    base
}
fn call(base: &str, method: &str, path: &str, token: &str, body: Value) -> (u16, Value) {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let mut req = client
        .request(method.parse().unwrap(), format!("{base}{path}"))
        .bearer_auth(token);
    if !body.is_null() {
        req = req.json(&body);
    }
    let resp = req.send().unwrap();
    let status = resp.status().as_u16();
    let text = resp.text().unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}
/// A control plane with one node, the policy that turns everything on deployed to it, its
/// tunnels allocated to their customers, and both classifiers trained and published.
struct Fabric {
    base: String,
    node: Node,
    token: String,
    /// Each customer's name and id.
    tenants: Vec<(String, String)>,
}
impl Fabric {
    fn new() -> Self {
        let base = serve();
        let op = |method: &str, path: &str, body: Value| {
            let (status, answer) = call(&base, method, path, OP, body);
            assert_eq!(status, 200, "{method} {path}: {answer}");
            answer
        };
        let (status, registered) = call(
            &base,
            "POST",
            "/v1/nodes/register",
            ENROLL,
            // As the agent registers: its capacity, its backends and where it is reached.
            json!({"name":"lhr-1","region":"lhr","capacity_gbps":40,"capacity_pps":2_000_000,
                   "backends":["asic","fpga","zc"],"advertise":"192.0.2.1:9091","tunnel_src":"192.0.2.1"}),
        );
        assert_eq!(status, 200, "{registered}");
        let node: Node = serde_json::from_value(registered["node"].clone()).unwrap();
        let token = registered["token"].as_str().unwrap().to_string();
        let mut policy: Value =
            serde_json::from_str(include_str!("../configs/policy.everything.json")).unwrap();
        // Northwind's tunnel ends on this node, as the location chosen for them.
        policy["tunnels"][0]["node"] = json!(node.id);
        op("POST", "/v1/policies", policy);
        op("POST", "/v1/policies/everything/deploy", Value::Null);
        // Each customer's tunnel is theirs, allocated after the fact.
        let mut tenants = Vec::new();
        for (name, prefix, tunnel) in [
            ("northwind", "203.0.113.0/24", "northwind"),
            ("contoso", "198.51.100.0/24", "contoso"),
            ("fabrikam", "2001:db8:100::/48", "fabrikam"),
        ] {
            let tenant = op(
                "POST",
                "/v1/tenants",
                json!({"name":name,"prefixes":[prefix]}),
            );
            let tunnels = op("GET", "/v1/tunnels", Value::Null);
            let mut saved = tunnels["tunnels"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["id"] == tunnel)
                .unwrap()
                .clone();
            let saved = saved.as_object_mut().unwrap();
            saved.retain(|k, _| {
                [
                    "id",
                    "prefixes",
                    "type",
                    "remote",
                    "key",
                    "direction",
                    "rate_mbps",
                    "node",
                    "mitigation",
                    "attack_pps",
                    "attack_mbps",
                    "comment",
                ]
                .contains(&k.as_str())
            });
            saved.insert("tenant".into(), tenant["id"].clone());
            let path = format!("/v1/tunnels/{tunnel}");
            let allocated = op("PUT", &path, Value::Object(saved.clone()));
            assert_eq!(allocated["tunnel"]["tenant"], tenant["id"]);
            tenants.push((name.to_string(), tenant["id"].as_str().unwrap().to_string()));
        }
        let samples: Value =
            serde_json::from_str(include_str!("../configs/ml.samples.json")).unwrap();
        op("POST", "/v1/ml/samples", samples);
        let model = op(
            "POST",
            "/v1/ml/train",
            json!({"epochs":30,"lr":0.2,"threshold":0.65}),
        );
        assert!(
            model["ready"] == true && model["http"]["ready"] == true,
            "{model}"
        );
        Fabric {
            base,
            node,
            token,
            tenants,
        }
    }
    /// What the node fetches: its program, and the published models.
    fn program(&self) -> Program {
        let path = format!("/v1/nodes/{}/program", self.node.id);
        let (status, program) = call(&self.base, "GET", &path, &self.token, Value::Null);
        assert_eq!(status, 200, "{program}");
        serde_json::from_value(program).unwrap()
    }
    fn model(&self) -> ml::Model {
        let (status, model) = call(&self.base, "GET", "/v1/ml/model", &self.token, Value::Null);
        assert_eq!(status, 200, "{model}");
        serde_json::from_value(model).unwrap()
    }
    /// The pipeline the node runs, as its agent installs it.
    fn pipeline(&self) -> Pipeline {
        let mut pipe = Pipeline::new(self.program());
        pipe.model = self.model();
        pipe
    }
    fn heartbeat(&self, stats: Value, tunnels: Value) {
        let path = format!("/v1/nodes/{}/heartbeat", self.node.id);
        let body = json!({"stats":stats,"tunnels":tunnels});
        let (status, answer) = call(&self.base, "POST", &path, &self.token, body);
        assert_eq!(status, 200, "{answer}");
    }
}
fn flow(proto: &str, src: &str, dst: &str, dport: i64, pps: i64, payload: &[u8]) -> Flow {
    Flow {
        src_ip: src.into(),
        dst_ip: dst.into(),
        proto: proto.into(),
        sport: 50000,
        dport,
        pps,
        payload: payload.to_vec(),
        has_payload: true,
        ..Default::default()
    }
}
fn udp(src: &str, dst: &str, dport: i64, pps: i64, payload: &[u8]) -> Flow {
    flow("udp", src, dst, dport, pps, payload)
}
/// A request the way FiveM's client makes one, which the published request model passes.
fn get(src: &str, path: &str) -> Flow {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 203.0.113.20:30120\r\nUser-Agent: CitizenFX/1\r\nAccept: */*\r\nAccept-Encoding: gzip\r\n\r\n"
    );
    flow("tcp", src, "203.0.113.20", 30120, 1, request.as_bytes())
}
fn decided(pipe: &mut Pipeline, f: &Flow, at: i64) -> (String, String, String) {
    let d = pipe.decide(f, at);
    (d.action, d.stage, d.reason)
}
fn expect(pipe: &mut Pipeline, f: &Flow, at: i64, action: &str, reason: &str) {
    let (got, stage, why) = decided(pipe, f, at);
    assert_eq!(
        (got.as_str(), why.as_str()),
        (action, reason),
        "{} from {} to {}:{} ({stage})",
        f.proto,
        f.src_ip,
        f.dst_ip,
        f.dport
    );
}
/// The origin answering a client enough to confirm it.
fn answered(pipe: &mut Pipeline, origin: &str, client: &str, at: i64) {
    let reply = Flow {
        src_ip: origin.into(),
        dst_ip: client.into(),
        proto: "udp".into(),
        pps: 4,
        ..Default::default()
    };
    for tick in 0..3 {
        pipe.observe_return(&reply, at + tick * 250);
    }
}
const QUERY: &[u8] = b"\xff\xff\xff\xffTSource Engine Query\0";

#[test]
fn the_stages_the_game_filters_and_the_classifiers_decide_together() {
    let f = Fabric::new();
    let mut pipe = f.pipeline();
    let t = T0;
    let ml_pass = "PF_RING ZC ml pass";
    // The stages first: an allow list, then drops and meters.
    let monitoring = udp("192.0.2.250", "203.0.113.10", 19132, 1, &[0x84]);
    expect(&mut pipe, &monitoring, t, "permit", "TCAM ACL permit");
    let bogon = udp("10.0.0.7", "203.0.113.10", 19132, 1, &[0x84]);
    expect(&mut pipe, &bogon, t, "drop", "TCAM ACL drop");
    // A source no packet can come from is dropped before any rule is asked, as a crafted packet.
    let nowhere = udp("0.0.0.7", "203.0.113.10", 19132, 1, &[0x84]);
    expect(
        &mut pipe,
        &nowhere,
        t,
        "drop",
        "crafted packet (stack): a source in 0.0.0.0/8, which never crosses a router",
    );
    let reflected = Flow {
        sport: 53,
        ..udp("100.64.0.53", "203.0.113.10", 40000, 10, b"answer")
    };
    expect(&mut pipe, &reflected, t, "drop", "TCAM ACL drop");
    let flood = udp("100.64.0.1", "203.0.113.10", 19132, 250_000, &[0x84]);
    expect(
        &mut pipe,
        &flood,
        t,
        "drop",
        "FPGA meter 200000 pps exceeded",
    );
    // A flood of SYNs from a source the server has no connection with is the SYN flood guard's,
    // ahead of the operator's meter; one from a source the server answers is the meter's.
    let syn = Flow {
        flags: "syn".into(),
        ..flow("tcp", "100.64.0.2", "203.0.113.20", 30120, 30_000, &[])
    };
    expect(&mut pipe, &syn, t, "drop", guards::SYN_WHY);
    answered(&mut pipe, "203.0.113.20", "100.64.0.4", t - 1_000);
    let known = Flow {
        src_ip: "100.64.0.4".into(),
        ..syn.clone()
    };
    expect(
        &mut pipe,
        &known,
        t,
        "drop",
        "FPGA meter 20000 pps exceeded",
    );
    let pings = flow("icmp", "100.64.0.3", "203.0.113.30", 0, 1500, &[]);
    expect(
        &mut pipe,
        &pings,
        t,
        "drop",
        "PF_RING ZC behavioral cap 1000 pps exceeded",
    );
    // The game filters: RakNet's handshake, A2S's challenge and FiveM's framing.
    let stranger = udp("100.64.1.1", "203.0.113.10", 19132, 1, &[0x84, 0, 0]);
    expect(
        &mut pipe,
        &stranger,
        t,
        "drop",
        "game filter raknet: packet id 0x84 from a source that has not completed the handshake",
    );
    let player = |payload: &[u8]| udp("192.0.2.10", "203.0.113.10", 19132, 1, payload);
    for step in [&[0x05][..], &[0x07], &[0x84, 0, 0]] {
        expect(&mut pipe, &player(step), t + 1, "permit", ml_pass);
    }
    let query = udp("192.0.2.11", "203.0.113.10", 27015, 1, QUERY);
    let d = pipe.decide(&query, t + 2);
    assert_eq!(
        (d.action.as_str(), d.reason.as_str()),
        ("challenge", "game filter a2s: unverified source challenged")
    );
    let answered_query = [QUERY, &d.reply[5..9]].concat();
    let answer = udp("192.0.2.11", "203.0.113.10", 27015, 1, &answered_query);
    expect(&mut pipe, &answer, t + 3, "permit", ml_pass);
    let runt = udp("100.64.1.2", "203.0.113.20", 30120, 1, &[1, 2]);
    expect(
        &mut pipe,
        &runt,
        t + 4,
        "drop",
        "game filter custom: packet is 2 bytes, shorter than the 4 this protocol allows",
    );
    // FiveM's HTTP on the same port, held to its rules and then to the request model.
    expect(
        &mut pipe,
        &get("192.0.2.12", "/players.json"),
        t + 5,
        "permit",
        ml_pass,
    );
    expect(
        &mut pipe,
        &get("192.0.2.12", "/players.json"),
        t + 6,
        "drop",
        "game filter http: GET /players.json: more than 1 request a second to this path from this source",
    );
    expect(
        &mut pipe,
        &get("192.0.2.13", "/admin/ban"),
        t + 7,
        "drop",
        "game filter http: GET /admin/ban: the path is blocked",
    );
    expect(
        &mut pipe,
        &get("192.0.2.13", "/secret"),
        t + 8,
        "drop",
        "game filter http: GET /secret: not a path this server allows",
    );
    let shaped = flow(
        "tcp",
        "100.64.1.3",
        "203.0.113.20",
        30120,
        1,
        b"GET /players.json?_=3c9e HTTP/1.0\r\n\r\n",
    );
    let (action, _, reason) = decided(&mut pipe, &shaped, t + 9);
    assert!(
        action == "drop" && reason.contains("by the request model"),
        "{reason}"
    );
    // The flow model has the last word on what no rule decides: here, NTP reflected at a game
    // port at a rate under every meter.
    let unnamed = Flow {
        sport: 123,
        ..udp("100.64.1.4", "203.0.113.30", 19132, 150_000, &[0; 8])
    };
    let (action, _, reason) = decided(&mut pipe, &unnamed, t + 10);
    assert!(
        action == "drop" && reason.starts_with("PF_RING ZC ml score"),
        "{reason}"
    );
    // And all of it holds over IPv6.
    let stranger6 = udp(
        "2001:db8:ffff::1",
        "2001:db8:100::10",
        19132,
        1,
        &[0x84, 0, 0],
    );
    expect(
        &mut pipe,
        &stranger6,
        t + 11,
        "drop",
        "game filter raknet: packet id 0x84 from a source that has not completed the handshake",
    );
    let player6 = |payload: &[u8]| udp("2001:db8:aaaa::1", "2001:db8:100::10", 19132, 1, payload);
    for step in [&[0x05][..], &[0x07], &[0x84, 0, 0]] {
        expect(&mut pipe, &player6(step), t + 12, "permit", ml_pass);
    }
    let stats = pipe.stats(t + 12);
    let game = |id: &str| {
        stats["games"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["filter_id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(game("bedrock")["dropped"], 1);
    assert_eq!(game("bedrock-v6")["dropped"], 1);
    assert_eq!(game("fivem")["http_dropped"], 4);
    assert_eq!(stats["ml"]["http_drops"], 1);
}
#[test]
fn reputation_lockdown_and_budgets_work_beside_everything_else() {
    let f = Fabric::new();
    let mut pipe = f.pipeline();
    let t = T0;
    // A player the origin keeps answering is verified, and takes the short path.
    answered(&mut pipe, "203.0.113.20", "192.0.2.20", t);
    let play = udp("192.0.2.20", "203.0.113.20", 30120, 1, &[1, 2, 3, 4]);
    expect(
        &mut pipe,
        &play,
        t + 1000,
        "permit",
        "verified source, fast path",
    );
    // A flood spread across four hundred sources, each under its own rate, spends the player
    // list's budget: past it strangers wait and the verified player does not.
    for i in 0..400 {
        let src = format!("100.65.{}.{}", i / 250, i % 250 + 1);
        let (action, _, reason) = decided(&mut pipe, &get(&src, "/players.json"), t + 1001);
        assert_eq!(action, "permit", "{src}: {reason}");
    }
    expect(
        &mut pipe,
        &get("100.65.9.9", "/players.json"),
        t + 1002,
        "drop",
        "game filter http: GET /players.json: more than 400 requests a second to this path from everyone, and this source is not verified",
    );
    expect(
        &mut pipe,
        &get("192.0.2.20", "/players.json"),
        t + 1003,
        "permit",
        "verified source, fast path",
    );
    // A stranger that keeps failing the RakNet handshake is boxed...
    let junk = udp("100.64.2.1", "203.0.113.10", 19132, 1, &[0x84, 0, 0]);
    for i in 0..4 {
        pipe.decide(&junk, t + 2000 + i);
    }
    expect(
        &mut pipe,
        &junk,
        t + 2010,
        "drop",
        "source is in the penalty box",
    );
    // ...and released once the origin is seen answering it: a real client, wrongly boxed.
    answered(&mut pipe, "203.0.113.10", "100.64.2.1", t + 2100);
    expect(
        &mut pipe,
        &junk,
        t + 3000,
        "permit",
        "verified source, fast path",
    );
    // Bursts on the game prefix, while the origin's replies are visible, lock it down: a source
    // no reply confirms is held to a trickle once its grace is over.
    for burst in 0..3 {
        let reflected = Flow {
            sport: 53,
            ..udp("100.64.3.1", "203.0.113.10", 40000, 50_000, b"answer")
        };
        pipe.decide(&reflected, t + 10_000 + burst * 2000);
    }
    answered(&mut pipe, "203.0.113.20", "192.0.2.21", t + 15_000);
    let newcomer = udp("100.64.4.1", "203.0.113.20", 30120, 1000, &[1, 2, 3, 4]);
    pipe.decide(&newcomer, t + 16_000);
    expect(
        &mut pipe,
        &newcomer,
        t + 16_600,
        "drop",
        "no return traffic confirms this source while the prefix is under attack",
    );
    let confirmed = udp("192.0.2.21", "203.0.113.20", 30120, 1000, &[1, 2, 3, 4]);
    expect(
        &mut pipe,
        &confirmed,
        t + 16_700,
        "permit",
        "verified source, fast path",
    );
    // The operator's permit for its monitoring holds through lockdown too.
    let monitoring = udp("192.0.2.250", "203.0.113.20", 30120, 1000, &[1, 2, 3, 4]);
    pipe.decide(&monitoring, t + 16_000);
    expect(
        &mut pipe,
        &monitoring,
        t + 16_700,
        "permit",
        "TCAM ACL permit",
    );
    let stats = pipe.stats(t + 16_700);
    assert_eq!(stats["pulsing"], true);
    assert_eq!(
        (
            &stats["reputation"]["freed"],
            &stats["egress"]["locked_down"]
        ),
        (&json!(1), &json!(1))
    );
    let fivem = stats["games"]
        .as_array()
        .unwrap()
        .iter()
        .find(|g| g["filter_id"] == "fivem")
        .unwrap()
        .clone();
    assert_eq!(fivem["http_budget_dropped"], 1);
    // The trickle is per source and outlasts the fabric recompiling: a newcomer that spent most
    // of its allowance before a reload has only the rest of it after.
    let locked = "no return traffic confirms this source while the prefix is under attack";
    let trickle = udp("100.64.4.2", "203.0.113.20", 30120, 300, &[1, 2, 3, 4]);
    pipe.decide(&trickle, t + 17_000);
    let (_, _, why) = decided(&mut pipe, &trickle, t + 17_600);
    assert_ne!(why, locked);
    pipe.load(f.program());
    expect(&mut pipe, &trickle, t + 17_700, "drop", locked);
}
#[test]
fn on_demand_mitigation_watches_one_customer_while_the_rest_are_filtered() {
    let f = Fabric::new();
    let mut pipe = f.pipeline();
    let t = T0;
    let watching = "watching only: tunnel contoso is under its attack thresholds";
    // Contoso is idle: what a rule would drop passes, while its storefront's HTTP rules hold.
    let reflected = Flow {
        sport: 53,
        ..udp("100.64.5.53", "198.51.100.10", 40000, 10, b"answer")
    };
    expect(&mut pipe, &reflected, t, "permit", watching);
    let admin = flow(
        "tcp",
        "100.64.5.1",
        "198.51.100.80",
        80,
        1,
        b"GET /wp-admin/setup.php HTTP/1.1\r\nHost: shop\r\n\r\n",
    );
    expect(
        &mut pipe,
        &admin,
        t + 1,
        "drop",
        "game filter http: GET /wp-admin/setup.php: the path is blocked",
    );
    // The operator's permit for its monitoring holds there too, as it would under mitigation.
    let probe = Flow {
        src_ip: "192.0.2.250".into(),
        ..admin.clone()
    };
    expect(&mut pipe, &probe, t + 1, "permit", watching);
    // Northwind, filtered always, is not watched at all.
    let at_northwind = Flow {
        dst_ip: "203.0.113.10".into(),
        ..reflected.clone()
    };
    expect(&mut pipe, &at_northwind, t + 2, "drop", "TCAM ACL drop");
    // A flood at Contoso's threshold starts its mitigation, and its whole policy applies, to the
    // flood first.
    let flood = Flow {
        pps: 150_000,
        ..reflected.clone()
    };
    expect(&mut pipe, &flood, t + 3, "drop", "TCAM ACL drop");
    expect(&mut pipe, &reflected, t + 4, "drop", "TCAM ACL drop");
    let stats = pipe.stats(t + 5);
    let row = &stats["mitigation"][0];
    assert_eq!(
        (
            &row["tunnel_id"],
            &row["active"],
            &row["wave"],
            &row["hold_seconds"]
        ),
        (&json!("contoso"), &json!(true), &json!(1), &json!(300))
    );
    // The control plane hears of it with the next heartbeat.
    f.heartbeat(stats, Value::Null);
    let (_, tunnels) = call(&f.base, "GET", "/v1/tunnels", OP, Value::Null);
    let contoso = tunnels["tunnels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == "contoso")
        .unwrap()
        .clone();
    let here = &contoso["nodes"][0];
    assert_eq!(
        (&here["mitigating"], &here["mitigation_wave"]),
        (&json!(true), &json!(1)),
        "{contoso}"
    );
}
#[test]
fn the_node_renders_and_reports_everything_it_is_given() {
    let f = Fabric::new();
    let program = f.program();
    // Three tunnels of every kind, their shapers and the firewall in front of them.
    let lines = tunnel::render(&program).unwrap();
    for id in ["northwind", "contoso", "fabrikam"] {
        assert!(
            lines.iter().any(|l| l.contains(&format!("scr-{id}"))),
            "{id}: {lines:#?}"
        );
    }
    let desired = provision::Desired {
        tunnels: program.tunnels.clone(),
        asic: program.asic.clone(),
        blackwell: program.blackwell.clone(),
        lines: lines.clone(),
        error: String::new(),
    };
    provision::plan(&desired, &Default::default()).unwrap();
    // Each rule keyed for the TCAM table its addresses belong in.
    let keys: Vec<_> = program.asic.iter().map(|r| r.tcam_key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "v4 src=192.0.2.250/32 dst=* proto=* dport=0 sport=0 pri=10",
            "v4 src=10.0.0.0/8 dst=* proto=* dport=0 sport=0 pri=20",
            "any src=* dst=* proto=udp dport=0 sport=53 pri=30",
        ]
    );
    // Every prefix announced, with its communities, towards the node's address where the family
    // allows, and Contoso's own session.
    let commands = bgp::commands(&program.announcements, 64512).unwrap();
    assert_eq!(
        commands,
        [
            "announce route 198.51.100.0/24 next-hop 192.0.2.1 community [ 64512:200 no-export ]",
            "announce route 2001:db8:100::/48",
            "announce route 203.0.113.0/24 next-hop 192.0.2.1 community [ 64512:100 ]",
        ]
    );
    let node = Node {
        tunnel_src: program.tunnel_src.clone(),
        ..f.node.clone()
    };
    let sessions = bgp::session_config(&program.sessions, &node, 64512).unwrap();
    assert!(
        sessions.iter().any(|l| l.contains("contoso_edge")),
        "{sessions:#?}"
    );
    // What the node reports renders as its own metrics and reaches the control plane's.
    let mut pipe = f.pipeline();
    pipe.decide(&get("192.0.2.30", "/players.json"), T0);
    pipe.decide(&udp("192.0.2.30", "198.51.100.10", 9, 1, &[1]), T0);
    let stats = pipe.stats(T0);
    let statuses: Vec<TunnelStatus> = program
        .tunnels
        .iter()
        .map(|t| TunnelStatus {
            tunnel_id: t.id.clone(),
            state: "up".into(),
            ..Default::default()
        })
        .collect();
    let mut m = Metrics::new();
    m.reports(
        &[json!({"node_id":node.id,"name":node.name,"region":node.region,"stats":stats})],
        T0,
    );
    m.announcements(&program.announcements);
    m.tunnels(&node, &program.tunnels, &statuses);
    let local = m.render().unwrap();
    for series in [
        "scrubline_rule_matches_total{",
        "scrubline_game_http_requests_total{",
        "scrubline_tunnel_mitigating{",
        "scrubline_tunnel_up{",
        "scrubline_bgp_announced{",
        "scrubline_prefix_ml_threshold_cut{",
        "scrubline_reputation_freed_total{",
    ] {
        assert!(local.contains(series), "{series} missing from:\n{local}");
    }
    f.heartbeat(stats, json!(statuses));
    // A second report, after more traffic to every customer, is what analytics counts from.
    for (src, dst) in [
        ("192.0.2.31", "203.0.113.10"),
        ("192.0.2.31", "198.51.100.10"),
        ("2001:db8:aaaa::31", "2001:db8:100::10"),
    ] {
        pipe.decide(&udp(src, dst, 9, 5, &[1]), T0 + 1000);
    }
    f.heartbeat(pipe.stats(T0 + 1000), json!(statuses));
    // Each customer sees its own prefix and nobody else's.
    for ((name, id), prefix) in
        f.tenants
            .iter()
            .zip(["203.0.113.0/24", "198.51.100.0/24", "2001:db8:100::/48"])
    {
        let path = format!("/v1/tenants/{id}/token");
        let (_, issued) = call(&f.base, "POST", &path, OP, Value::Null);
        let token = issued["token"].as_str().unwrap();
        let (status, overview) = call(&f.base, "GET", "/v1/analytics/overview", token, Value::Null);
        assert_eq!(status, 200, "{name}: {overview}");
        let rows = overview["prefixes"].as_array().unwrap();
        assert!(
            rows.len() == 1 && rows[0]["prefix"] == prefix && rows[0]["offered"].as_u64() > Some(0),
            "{name}: {overview}"
        );
    }
    // The fabric's view carries each node as a whole; a node's own view, every series it renders.
    let (status, fleet) = call(&f.base, "GET", "/metrics", OP, Value::Null);
    let fleet = fleet.as_str().unwrap_or_default().to_string();
    assert_eq!(status, 200, "{fleet}");
    for series in [
        "scrubline_decisions_total{",
        "scrubline_stage_dropped_total{",
        "scrubline_crafted_mode{",
        "scrubline_node_tunnels{",
        "scrubline_prefix_announcers{",
        "scrubline_control_ml_false_positive_rate",
    ] {
        assert!(fleet.contains(series), "{series} missing from:\n{fleet}");
    }
    for series in [
        "scrubline_prefix_offered_pps{",
        "scrubline_game_http_requests_total{",
        "scrubline_tunnel_up{",
    ] {
        assert!(!fleet.contains(series), "{series} in the fabric's view");
    }
    let path = format!("/metrics?node={}", f.node.id);
    let (status, own) = call(&f.base, "GET", &path, OP, Value::Null);
    let own = own.as_str().unwrap_or_default().to_string();
    assert_eq!(status, 200, "{own}");
    for series in [
        "scrubline_prefix_offered_pps{",
        "scrubline_game_http_requests_total{",
        "scrubline_tunnel_mitigating{",
        "scrubline_tunnel_up{",
        "scrubline_bgp_announced{",
    ] {
        assert!(own.contains(series), "{series} missing from:\n{own}");
    }
    assert!(!own.contains("scrubline_control_"), "{own}");
    let (status, _) = call(&f.base, "GET", "/metrics?node=node-none", OP, Value::Null);
    assert_eq!(status, 404);
    let held = fleet
        .lines()
        .find_map(|l| l.strip_prefix("scrubline_control_resident_bytes "))
        .and_then(|v| v.parse::<f64>().ok());
    assert!(held > Some(0.0), "{fleet}");
}
#[test]
fn an_attack_of_crafted_packets_tells_the_customer_what_stopped_it() {
    let f = Fabric::new();
    let mut pipe = f.pipeline();
    f.heartbeat(pipe.stats(T0), json!([]));
    // A SYN-FIN flood at Northwind's game server: no rule stops it, the checks do.
    let flood = Flow {
        flags: "syn,fin".into(),
        ..flow("tcp", "100.64.9.1", "203.0.113.10", 443, 100_000, &[])
    };
    let d = pipe.decide(&flood, T0 + 1000);
    assert_eq!((d.action.as_str(), d.check.as_str()), ("drop", "tcp_flags"));
    f.heartbeat(pipe.stats(T0 + 1000), json!([]));
    let (name, id) = &f.tenants[0];
    let path = format!("/v1/tenants/{id}/token");
    let (_, issued) = call(&f.base, "POST", &path, OP, Value::Null);
    let token = issued["token"].as_str().unwrap();
    let (status, events) = call(&f.base, "GET", "/v1/analytics/events", token, Value::Null);
    assert_eq!(status, 200, "{name}: {events}");
    assert_eq!(events["events"][0]["prefix"], "203.0.113.0/24", "{events}");
    assert_eq!(
        events["events"][0]["vectors"],
        json!([{"crafted":"stack","flows":1,"dropped":100_000}]),
        "{events}"
    );
}
#[test]
fn a_cldap_reflection_attack_tells_the_customer_what_stopped_it() {
    let f = Fabric::new();
    let mut pipe = f.pipeline();
    f.heartbeat(pipe.stats(T0), json!([]));
    // Domain controllers answering rootDSE queries forged from Northwind's game server.
    let flood = Flow {
        sport: 389,
        ..udp(
            "198.18.7.7",
            "203.0.113.10",
            27015,
            100_000,
            &[0x30, 0x84, 0x00, 0x00, 0x0b, 0xb0, 0x02, 0x01, 0x01, 0x64],
        )
    };
    let d = pipe.decide(&flood, T0 + 1000);
    assert_eq!(
        (d.action.as_str(), d.reflection.as_str()),
        ("drop", "cldap")
    );
    f.heartbeat(pipe.stats(T0 + 1000), json!([]));
    let (name, id) = &f.tenants[0];
    let path = format!("/v1/tenants/{id}/token");
    let (_, issued) = call(&f.base, "POST", &path, OP, Value::Null);
    let token = issued["token"].as_str().unwrap();
    let (status, events) = call(&f.base, "GET", "/v1/analytics/events", token, Value::Null);
    assert_eq!(status, 200, "{name}: {events}");
    assert_eq!(events["events"][0]["prefix"], "203.0.113.0/24", "{events}");
    assert_eq!(
        events["events"][0]["vectors"],
        json!([{"reflection":"cldap","flows":1,"dropped":100_000}]),
        "{events}"
    );
    // The fabric's metrics carry the guard on every node.
    let (_, fleet) = call(&f.base, "GET", "/metrics", OP, Value::Null);
    let fleet = fleet.as_str().unwrap_or_default();
    assert!(
        fleet.contains("scrubline_reflection_dropped_total{"),
        "{fleet}"
    );
    assert!(fleet.contains("scrubline_reflection_mode{"), "{fleet}");
}
#[test]
fn a_gre_flood_tells_the_customer_what_stopped_it() {
    let f = Fabric::new();
    let mut pipe = f.pipeline();
    f.heartbeat(pipe.stats(T0), json!([]));
    // A botnet's GRE flood at Northwind's game server.
    let flood = Flow {
        sport: 0,
        dport: 0,
        ..flow("gre", "100.64.9.47", "203.0.113.10", 0, 100_000, &[])
    };
    let d = pipe.decide(&flood, T0 + 1000);
    assert_eq!((d.action.as_str(), d.guard.as_str()), ("drop", "protocol"));
    f.heartbeat(pipe.stats(T0 + 1000), json!([]));
    let (name, id) = &f.tenants[0];
    let path = format!("/v1/tenants/{id}/token");
    let (_, issued) = call(&f.base, "POST", &path, OP, Value::Null);
    let token = issued["token"].as_str().unwrap();
    let (status, events) = call(&f.base, "GET", "/v1/analytics/events", token, Value::Null);
    assert_eq!(status, 200, "{name}: {events}");
    assert_eq!(
        events["events"][0]["vectors"],
        json!([{"protocol":"gre","flows":1,"dropped":100_000}]),
        "{events}"
    );
    let (_, fleet) = call(&f.base, "GET", "/metrics", OP, Value::Null);
    let fleet = fleet.as_str().unwrap_or_default();
    for series in [
        "scrubline_protocol_dropped_total{",
        "scrubline_protocol_mode{",
        "scrubline_ack_flood_mode{",
    ] {
        assert!(fleet.contains(series), "{series} missing from:\n{fleet}");
    }
}
#[test]
fn a_booters_multi_vector_attack_tells_the_customer_every_vector_that_stopped_it() {
    let f = Fabric::new();
    let mut pipe = f.pipeline();
    f.heartbeat(pipe.stats(T0), json!([]));
    let at = T0 + 1000;
    // What a booter's "multi-vector" method sends at once: NTP servers' monlist answers and
    // memcached's values reflected at Northwind's game server, a SYN flood from forged sources,
    // and a ping flood.
    let mut monlist = vec![0xd7, 0x00, 0x03, 0x2a, 0x00, 0x06, 0x00, 0x48];
    monlist.resize(440, 0);
    let mut memcached = vec![0, 1, 0, 0, 0, 9, 0, 0];
    memcached.extend(b"VALUE a 0 1000000\r\n");
    let reflected = [(123, "ntp", monlist), (11211, "memcached", memcached)];
    for (port, vector, answer) in reflected {
        let flood = Flow {
            sport: port,
            ..udp("198.18.9.1", "203.0.113.10", 27015, 100_000, &answer)
        };
        let d = pipe.decide(&flood, at);
        assert_eq!((d.action.as_str(), d.reflection.as_str()), ("drop", vector));
    }
    let syn = Flow {
        flags: "syn".into(),
        ..flow("tcp", "100.64.9.1", "203.0.113.10", 443, 100_000, &[])
    };
    assert_eq!(pipe.decide(&syn, at).guard, "syn_flood");
    let pings = flow("icmp", "100.64.9.2", "203.0.113.10", 0, 100_000, &[]);
    assert_eq!(pipe.decide(&pings, at).guard, "icmp");
    f.heartbeat(pipe.stats(at), json!([]));
    let (_, id) = &f.tenants[0];
    let (_, issued) = call(
        &f.base,
        "POST",
        &format!("/v1/tenants/{id}/token"),
        OP,
        Value::Null,
    );
    let token = issued["token"].as_str().unwrap();
    let (status, events) = call(&f.base, "GET", "/v1/analytics/events", token, Value::Null);
    assert_eq!(status, 200, "{events}");
    let vectors = events["events"][0]["vectors"].as_array().unwrap().clone();
    for (kind, name) in [
        ("reflection", "ntp"),
        ("reflection", "memcached"),
        ("syn_flood", "tcp"),
        ("icmp", "flood"),
    ] {
        assert!(
            vectors
                .iter()
                .any(|v| v[kind] == name && v["dropped"] == 100_000),
            "{kind} {name}: {events}"
        );
    }
    let (_, fleet) = call(&f.base, "GET", "/metrics", OP, Value::Null);
    let fleet = fleet.as_str().unwrap_or_default();
    for series in [
        "scrubline_reflection_dropped_total{",
        "scrubline_syn_flood_dropped_total{",
        "scrubline_icmp_dropped_total{",
        "scrubline_fragment_mode{",
        "scrubline_game_http_pending{",
    ] {
        assert!(fleet.contains(series), "{series} missing from:\n{fleet}");
    }
}
#[test]
fn changes_through_the_api_reach_the_running_node_without_losing_its_state() {
    let f = Fabric::new();
    let mut pipe = f.pipeline();
    let t = T0;
    let player = |payload: &[u8]| udp("192.0.2.40", "203.0.113.10", 19132, 1, payload);
    pipe.decide(&player(&[0x05]), t);
    pipe.decide(&player(&[0x07]), t + 1);
    expect(
        &mut pipe,
        &get("192.0.2.40", "/players.json"),
        t + 2,
        "permit",
        "PF_RING ZC ml pass",
    );
    // Contoso is switched to being filtered always, and the node installs the new program.
    let (status, answer) = call(
        &f.base,
        "PUT",
        "/v1/tunnels/contoso/mitigation",
        OP,
        json!({"mitigation":"always"}),
    );
    assert_eq!(status, 200, "{answer}");
    let program = f.program();
    assert!(program.tunnels.iter().all(|t| t.mitigation.is_empty()));
    pipe.load(program);
    // What Contoso's idle tunnel would have let through is dropped now...
    let reflected = Flow {
        sport: 53,
        ..udp("100.64.6.53", "198.51.100.10", 40000, 10, b"answer")
    };
    expect(&mut pipe, &reflected, t + 3, "drop", "TCAM ACL drop");
    // ...while the player connected before the change plays on, and the player list's rate,
    // counted before it, still holds.
    expect(
        &mut pipe,
        &player(&[0x84, 0, 0]),
        t + 4,
        "permit",
        "PF_RING ZC ml pass",
    );
    expect(
        &mut pipe,
        &get("192.0.2.40", "/players.json"),
        t + 5,
        "drop",
        "game filter http: GET /players.json: more than 1 request a second to this path from this source",
    );
}
/// The keys of `a` missing from `b`, recursively, by path.
fn missing(a: &Value, b: &Value, path: &str, out: &mut Vec<String>) {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in a {
                match b.get(k) {
                    Some(w) => missing(v, w, &format!("{path}.{k}"), out),
                    None => out.push(format!("{path}.{k}")),
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            for (i, (v, w)) in a.iter().zip(b).enumerate() {
                missing(v, w, &format!("{path}[{i}]"), out);
            }
        }
        _ => {}
    }
}
#[test]
fn the_control_plane_keeps_everything_the_node_reports() {
    let f = Fabric::new();
    let mut pipe = f.pipeline();
    // Enough traffic that every part of the report has something in it: rules, filters, HTTP,
    // the classifiers, reputation, return traffic, pulses and a mitigation.
    answered(&mut pipe, "203.0.113.20", "192.0.2.50", T0);
    pipe.decide(&get("192.0.2.51", "/players.json"), T0 + 1000);
    pipe.decide(
        &udp("100.64.7.1", "203.0.113.10", 19132, 1, &[0x84]),
        T0 + 1001,
    );
    let flood = Flow {
        sport: 53,
        ..udp("100.64.7.53", "198.51.100.10", 40000, 150_000, b"answer")
    };
    for burst in 0..3 {
        pipe.decide(&flood, T0 + 2000 + burst * 2000);
    }
    // And a crafted packet, so the checks' counters and the prefix's own are in it too.
    pipe.decide(
        &udp("0.0.0.9", "203.0.113.10", 19132, 1, &[0x84]),
        T0 + 7000,
    );
    let stats = pipe.stats(T0 + 8000);
    assert!(stats["mitigation"].is_array() && stats["games"].is_array());
    assert!(stats["prefixes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["crafted"][0]["class"] == "stack"));
    let kept = serde_json::to_value(
        serde_json::from_value::<pathfinder::wire::Stats>(stats.clone()).unwrap(),
    )
    .unwrap();
    let mut lost = Vec::new();
    missing(&stats, &kept, "stats", &mut lost);
    assert!(
        lost.is_empty(),
        "dropped by the heartbeat contract: {lost:#?}"
    );
}

/// The first tenant's discovered ports, as the control plane serves them.
fn discovered(fabric: &Fabric) -> Vec<Value> {
    let (_, id) = &fabric.tenants[0];
    let (_, issued) = call(
        &fabric.base,
        "POST",
        &format!("/v1/tenants/{id}/token"),
        OP,
        Value::Null,
    );
    let (status, result) = call(
        &fabric.base,
        "GET",
        "/v1/analytics/discovered-ports",
        issued["token"].as_str().unwrap(),
        Value::Null,
    );
    assert_eq!(status, 200, "{result}");
    result["ports"].as_array().unwrap().clone()
}

#[test]
fn learns_the_query_port_and_scopes_it_to_the_owning_service() {
    let fabric = Fabric::new();
    let mut pipe = fabric.pipeline();
    let at = chrono::Utc::now().timestamp_millis() - 3000;
    let request = udp(
        "192.0.2.31",
        "203.0.113.10",
        27016,
        1,
        b"\xff\xff\xff\xffTSource Engine Query\0",
    );
    let response = Flow {
        src_ip: request.dst_ip.clone(),
        dst_ip: request.src_ip.clone(),
        sport: request.dport,
        dport: request.sport,
        payload: b"\xff\xff\xff\xffA1234".to_vec(),
        ..request.clone()
    };
    pipe.observe_return(&response, at);
    assert_eq!(pipe.stats(at)["discovered_ports"], json!([]));
    pipe.decide(&request, at + 1);
    pipe.observe_return(&response, at + 2);
    fabric.heartbeat(pipe.stats(at + 2000), Value::Null);
    let rows = discovered(&fabric);
    // A challenge alone names no game and no game port.
    assert_eq!(rows[0]["auto_filter"]["eligible"], false, "{rows:?}");
    assert_eq!(rows[0]["auto_filter"]["profile"], "a2s");
    assert!(rows[0].get("server_info").is_none(), "{rows:?}");
    // The client answers the challenge, and the server describes itself: its game traffic is on
    // 27015, so 27016 is a dedicated query port.
    let mut answered = request.clone();
    answered.payload = b"\xff\xff\xff\xffTSource Engine Query\0\x01\x02\x03\x04".to_vec();
    let mut described = response.clone();
    described.payload = b"\xff\xff\xff\xffI\x11Server\0map\0cstrike\0Counter-Strike: Source\0\xf0\x00\x01\x10\x00d\x6c\x00\x01\x31\x00\x80\x87\x69".to_vec();
    pipe.decide(&answered, at + 3);
    pipe.observe_return(&described, at + 4);
    fabric.heartbeat(pipe.stats(at + 2000), Value::Null);
    let rows = discovered(&fabric);
    assert_eq!(
        rows[0]["server_info"]["game"], "Counter-Strike: Source",
        "{rows:?}"
    );
    assert_eq!(rows[0]["server_info"]["game_port"], 27015);
    assert_eq!(rows[0]["auto_filter"]["eligible"], true, "{rows:?}");
    for (index, (_, id)) in fabric.tenants.iter().enumerate() {
        let (_, issued) = call(
            &fabric.base,
            "POST",
            &format!("/v1/tenants/{id}/token"),
            OP,
            Value::Null,
        );
        let (status, result) = call(
            &fabric.base,
            "GET",
            "/v1/analytics/discovered-ports",
            issued["token"].as_str().unwrap(),
            Value::Null,
        );
        assert_eq!(status, 200, "{result}");
        let rows = result["ports"].as_array().unwrap();
        if index == 0 {
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["destination"], "203.0.113.10/32");
            assert_eq!(rows[0]["port"], 27016);
            assert_eq!(rows[0]["protocol"], "a2s");
            assert_eq!(rows[0]["confirmations"], 2);
        } else {
            assert!(rows.is_empty(), "{result}");
        }
    }
}

#[test]
fn blackwell_blocks_only_the_over_limit_host_and_recovers() {
    let rule = Rule {
        id: "bw-example".into(),
        stage: "zc".into(),
        action: "drop".into(),
        r#match: Match {
            dst_cidr: "203.0.113.10/32".into(),
            attack_pps: 100,
            ..Default::default()
        },
        ..Default::default()
    };
    let host = rule.host_blackhole().unwrap();
    let program = Program {
        prefixes: vec!["203.0.113.0/24".into()],
        blackwell: vec![host],
        ..Default::default()
    };
    let mut pipe = Pipeline::new(program.clone());
    let target = |pps| udp("192.0.2.2", "203.0.113.10", 4321, pps, &[1]);
    let neighbor = udp("192.0.2.2", "203.0.113.11", 4321, 140, &[1]);
    assert_eq!(pipe.decide(&neighbor, 10_000).action, "permit");
    assert_eq!(pipe.decide(&target(60), 10_001).action, "permit");
    let dropped = pipe.decide(&target(45), 10_100);
    assert_eq!(dropped.action, "drop");
    assert_eq!(dropped.rule_id, rule.id);
    pipe.load(program);
    assert_eq!(pipe.decide(&target(1), 11_500).action, "drop");
    assert_eq!(pipe.decide(&neighbor, 11_501).action, "permit");
    assert_eq!(pipe.decide(&target(1), 12_101).action, "permit");
    let mut broad = rule.clone();
    broad.r#match.dst_cidr = "203.0.113.0/24".into();
    assert!(broad.host_blackhole().is_none());
    let mut monitor = rule;
    monitor.action = "count".into();
    assert!(monitor.host_blackhole().is_none());
}

#[test]
fn blackwell_provisioning_routes_only_assigned_hosts_through_the_blackhole() {
    let mut desired = provision::Desired::default();
    desired.tunnels.push(NodeTunnel {
        prefixes: vec!["203.0.113.0/24".into(), "2001:db8:100::/48".into()],
        ..Default::default()
    });
    desired.blackwell = ["203.0.113.10", "198.51.100.3", "2001:db8:100::9"]
        .into_iter()
        .map(|ip| HostBlackhole {
            address: ip.parse().unwrap(),
            rule_id: "bw-sample".into(),
            max_pps: 120,
        })
        .collect();
    let plan = provision::plan(&desired, &Default::default()).unwrap();
    assert!(plan.nft.contains("203.0.113.10 : jump bw_active4_0"));
    assert!(plan.nft.contains("2001:db8:100::9 : jump bw_active6_0"));
    assert!(!plan.nft.contains("198.51.100.3"));
    assert!(!plan.nft.contains("203.0.113.0/24 :"));
    assert!(plan
        .nft
        .contains("limit rate over 120/second burst 120 packets update @bw_active4"));
    assert!(plan.nft.contains("ip daddr @bw_active4 counter drop"));
    assert!(plan.nft.contains("timeout 2s; size 1024"));
}
