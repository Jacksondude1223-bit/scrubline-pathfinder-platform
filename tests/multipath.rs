use pathfinder::{compiler, model::*, provision, tunnel, validation};
use std::collections::{BTreeMap, BTreeSet};

fn fixture() -> (Policy, Node) {
    let prefix = "203.0.113.1/32".to_string();
    let node = Node {
        id: "edge".into(),
        name: "Edge".into(),
        region: "test".into(),
        tunnel_src: "192.0.2.254".into(),
        status: "ready".into(),
        ..Default::default()
    };
    let mut tunnels = Vec::new();
    for (id, local, remote, key) in [
        ("one", "192.0.2.1", "192.0.2.2", 11),
        ("two", "198.51.100.1", "198.51.100.2", 12),
    ] {
        tunnels.push(Tunnel {
            id: id.into(),
            node: node.id.clone(),
            tenant: "tenant-a".into(),
            local: local.into(),
            remote: remote.into(),
            key,
            required: true,
            prefixes: vec![prefix.clone()],
            ..Default::default()
        });
    }
    (
        Policy {
            id: "multi".into(),
            name: "Shared protected IP".into(),
            protected: vec![prefix.clone()],
            steering: vec![Steering {
                prefix,
                pre_routed: true,
                ..Default::default()
            }],
            tunnels,
            ..Default::default()
        },
        node,
    )
}
#[test]
fn same_service_ipv4_group_has_one_equal_cost_route() {
    let (policy, node) = fixture();
    validation::policy(&policy).unwrap();
    let built = compiler::tunnels_for(&policy, &node, &policy.protected);
    assert_eq!(built.len(), 2);
    let lines = tunnel::commands(&built).unwrap();
    let routes: Vec<_> = lines
        .iter()
        .filter(|line| line.starts_with("ip route replace"))
        .collect();
    assert_eq!(routes, [&"ip route replace 203.0.113.1/32 nexthop dev scr-one weight 1 nexthop dev scr-two weight 1".to_string()]);
    let rendered = tunnel::render(&Program {
        tunnels: built.clone(),
        prefixes: policy.protected.clone(),
        ..Default::default()
    })
    .unwrap();
    let desired = provision::Desired {
        tunnels: built,
        lines: rendered,
        ..Default::default()
    };
    let pass = provision::plan(&desired, &provision::Observed::default()).unwrap();
    if let Ok(path) = std::env::var("MULTIPATH_FIXTURE_FILE") {
        std::fs::write(path, serde_json::to_vec(&serde_json::json!({"iproute2": desired.lines, "tunnels": desired.tunnels, "nft": pass.nft})).unwrap()).unwrap();
    }
}
#[test]
fn different_services_nodes_or_unapproved_networks_cannot_share_an_ip() {
    let (mut policy, _) = fixture();
    policy.tunnels[1].tenant = "tenant-b".into();
    assert!(validation::policy(&policy).is_err());
    policy.tunnels[1].tenant = policy.tunnels[0].tenant.clone();
    policy.tunnels[1].node = "other".into();
    assert!(validation::policy(&policy).is_err());
    policy.tunnels[1].node = policy.tunnels[0].node.clone();
    policy.steering[0].pre_routed = false;
    assert!(validation::policy(&policy).is_err());
}
#[test]
fn unsafe_multipath_commands_are_rejected() {
    for line in [
        "ip route replace 0.0.0.0/0 nexthop dev scr-one weight 1 nexthop dev scr-two weight 1",
        "ip route replace 203.0.113.1/32 nexthop dev eth0 weight 1 nexthop dev scr-two weight 1",
        "ip route replace 203.0.113.1/32 nexthop dev scr-one weight 1 nexthop dev scr-one weight 1",
        "ip route replace 203.0.113.1/32 nexthop dev scr-one weight 2 nexthop dev scr-two weight 1",
    ] {
        let desired = provision::Desired {
            lines: vec![line.into()],
            ..Default::default()
        };
        assert!(
            provision::plan(&desired, &provision::Observed::default()).is_err(),
            "{line}"
        );
    }
}
#[test]
fn reducing_a_group_replaces_the_route_without_deleting_the_destination() {
    let (policy, node) = fixture();
    let mut built = compiler::tunnels_for(&policy, &node, &policy.protected);
    built.truncate(1);
    let lines = tunnel::commands(&built).unwrap();
    let desired = provision::Desired {
        tunnels: built,
        lines,
        ..Default::default()
    };
    let observed = provision::Observed {
        links: BTreeMap::new(),
        routes: BTreeSet::from([
            ("203.0.113.1/32".into(), "scr-one".into()),
            ("203.0.113.1/32".into(), "scr-two".into()),
        ]),
        multipath: BTreeSet::from(["203.0.113.1/32".into()]),
        ..Default::default()
    };
    let pass = provision::plan(&desired, &observed).unwrap();
    assert!(!pass.steps.iter().any(|step| step.argv.starts_with(&[
        "ip".into(),
        "route".into(),
        "del".into()
    ])));
    assert!(pass
        .steps
        .iter()
        .any(|step| step.argv == ["ip", "route", "replace", "203.0.113.1/32", "dev", "scr-one"]));
}
