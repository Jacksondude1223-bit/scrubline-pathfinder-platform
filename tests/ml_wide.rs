use pathfinder::{
    ml::{self, Sample},
    model::Flow,
};

struct Rng(u64);
impl Rng {
    fn next(&mut self, low: i64, high: i64) -> i64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        low + ((self.0 >> 33) % (high - low + 1) as u64) as i64
    }
}
fn sample(flow: Flow, label: i64) -> Sample {
    Sample {
        flow,
        label,
        ..Default::default()
    }
}
/// A game server's players and a flood aimed at the same port. The flood's sources each send at
/// a player's rate from a player's kind of port, so rate, protocol and ports say nothing; its
/// packets are full-size padding where the game's are small and varied.
fn game_flood(seed: u64, count: usize) -> Vec<Sample> {
    let mut r = Rng(seed);
    let mut out = Vec::new();
    for i in 0..count {
        let attack = i % 2 == 1;
        let length = if attack {
            r.next(1200, 1400)
        } else {
            r.next(60, 220)
        };
        let payload: Vec<u8> = if attack {
            vec![r.next(0, 255) as u8; 48]
        } else {
            (0..48).map(|_| r.next(0, 255) as u8).collect()
        };
        out.push(sample(
            Flow {
                src_ip: format!("198.51.100.{}", r.next(1, 250)),
                dst_ip: "203.0.113.10".into(),
                proto: "udp".into(),
                sport: r.next(20000, 60000),
                dport: 27015,
                pps: r.next(20, 200),
                length: Some(length as u32),
                ttl: Some(r.next(48, 120) as u8),
                payload,
                has_payload: true,
                ..Default::default()
            },
            i64::from(attack),
        ));
    }
    out
}
fn rates(model: &ml::Model, samples: &[Sample]) -> (f64, f64) {
    let (mut caught, mut attacks, mut dropped, mut clean) = (0.0, 0.0, 0.0, 0.0);
    for s in samples {
        let over = ml::score(model, &s.flow) >= model.threshold;
        if s.label == 1 {
            attacks += 1.0;
            caught += f64::from(u8::from(over));
        } else {
            clean += 1.0;
            dropped += f64::from(u8::from(over));
        }
    }
    (caught / attacks, dropped / clean)
}

#[test]
fn the_wide_model_separates_a_flood_the_flow_model_cannot_see() {
    let training = game_flood(1, 400);
    let unseen = game_flood(99, 2000);
    let model = ml::train(&training, 0, 0.0, 0.0, ml::FALSE_POSITIVE_LIMIT).unwrap();
    let wide = model.wide.as_deref().expect("a wide model is published");
    assert_eq!(wide.weights.len(), ml::WIDE_FEATURES);
    assert!(std::ptr::eq(model.judging(), wide));
    let narrow = ml::Model {
        wide: None,
        ..model.clone()
    };
    let (narrow_caught, narrow_dropped) = rates(&narrow, &unseen);
    let (wide_caught, wide_dropped) = rates(wide, &unseen);
    println!(
        "game flood, 2000 unseen flows: flow model catches {:.1}% and drops {:.1}% of clean; wide model catches {:.1}% and drops {:.1}% of clean (threshold {:.2})",
        narrow_caught * 100.0,
        narrow_dropped * 100.0,
        wide_caught * 100.0,
        wide_dropped * 100.0,
        wide.threshold
    );
    assert_eq!(wide.threshold, 0.7);
    // Nothing the flow model sees differs between the two, so it is right about half the time
    // at best, whichever way it leans.
    assert!(
        narrow_caught - narrow_dropped < 0.2,
        "{narrow_caught} {narrow_dropped}"
    );
    assert!(wide_caught >= 0.99, "{wide_caught}");
    assert!(wide_dropped <= ml::FALSE_POSITIVE_LIMIT, "{wide_dropped}");
    assert!(wide.false_positive_rate <= ml::FALSE_POSITIVE_LIMIT);
    assert!(wide.recall >= model.recall);
}

#[test]
fn fitting_is_deterministic_and_leaves_the_flow_model_as_it_was() {
    let samples = game_flood(7, 200);
    let a = ml::train(&samples, 0, 0.0, 0.0, ml::FALSE_POSITIVE_LIMIT).unwrap();
    let b = ml::train(&samples, 0, 0.0, 0.0, ml::FALSE_POSITIVE_LIMIT).unwrap();
    assert_eq!(a.weights, b.weights);
    assert_eq!(
        a.wide.as_ref().unwrap().weights,
        b.wide.as_ref().unwrap().weights
    );
    assert_eq!(a.weights.len(), ml::FEATURE_COUNT);
    assert_eq!(a.threshold, 0.7);
}

#[test]
fn a_wide_model_of_another_shape_or_not_ready_is_not_judged_with() {
    let mut model = ml::train(&game_flood(3, 200), 0, 0.0, 0.0, ml::FALSE_POSITIVE_LIMIT).unwrap();
    let flow = &game_flood(5, 2)[1].flow;
    let wide_score = ml::score(model.judging(), flow);
    assert!(wide_score > 0.9, "{wide_score}");
    model.wide.as_mut().unwrap().weights.push(1.0);
    assert!(std::ptr::eq(model.judging(), &model));
    assert_eq!(ml::score(model.wide.as_ref().unwrap(), flow), 0.0);
    model.wide.as_mut().unwrap().weights.pop();
    model.wide.as_mut().unwrap().ready = false;
    assert!(std::ptr::eq(model.judging(), &model));
    // A control plane that never fitted one, or a model published before there was one.
    let old: ml::Model = serde_json::from_value(
        serde_json::json!({"weights":[0,0,0,0,0,0,0],"ready":true,"threshold":0.7}),
    )
    .unwrap();
    assert!(old.wide.is_none());
    assert!(std::ptr::eq(old.judging(), &old));
    assert!(serde_json::to_value(&old).unwrap().get("wide").is_none());
}

#[test]
fn a_known_good_sample_the_wide_model_would_drop_leaves_it_out_and_the_flow_model_published() {
    let mut samples = game_flood(11, 400);
    // A customer's own traffic that looks like the flood: full-size packets of one repeated byte.
    let mut known = game_flood(13, 2).remove(1);
    known.label = 0;
    known.known_good = true;
    samples.push(known.clone());
    let mut model = ml::train(&samples, 0, 0.0, 0.0, ml::FALSE_POSITIVE_LIMIT).unwrap();
    let wide = model.wide.as_deref().expect("fitted before it is vetted");
    assert!(ml::score(wide, &known.flow) >= wide.threshold);
    let outcome = ml::vet(&mut model, &samples, ml::FALSE_POSITIVE_LIMIT);
    assert!(model.wide.is_none());
    assert!(outcome.is_ok(), "{outcome:?}");
    // Whatever became of the wide model, the flow model is judged on its own terms.
    let mut alone = ml::Model {
        wide: None,
        ..model.clone()
    };
    assert_eq!(
        outcome.is_ok(),
        ml::vet(&mut alone, &samples, ml::FALSE_POSITIVE_LIMIT).is_ok()
    );
}

#[test]
fn records_without_the_extra_fields_never_publish_a_step_back() {
    #[derive(serde::Deserialize)]
    struct File {
        samples: Vec<Sample>,
    }
    let file: File = serde_json::from_str(include_str!("../configs/ml.samples.json")).unwrap();
    let model = ml::train(&file.samples, 300, 0.2, 0.65, ml::FALSE_POSITIVE_LIMIT).unwrap();
    println!(
        "configs/ml.samples.json: flow model recall {:.2}, false positives {:.2}; wide model {}",
        model.recall,
        model.false_positive_rate,
        model
            .wide
            .as_deref()
            .map_or("not published".into(), |w| format!(
                "recall {:.2}, false positives {:.2}, threshold {:.2}",
                w.recall, w.false_positive_rate, w.threshold
            ))
    );
    if let Some(w) = model.wide.as_deref() {
        assert!(w.false_positive_rate <= ml::FALSE_POSITIVE_LIMIT);
        assert!(w.recall >= model.recall);
    }
    // Only one kind of sample: there is nothing to weigh, so no wide model.
    let clean: Vec<Sample> = file
        .samples
        .iter()
        .filter(|s| s.label == 0)
        .cloned()
        .collect();
    assert!(ml::train(&clean, 0, 0.0, 0.0, ml::FALSE_POSITIVE_LIMIT)
        .unwrap()
        .wide
        .is_none());
}

#[test]
fn missing_fields_are_told_apart_from_small_values() {
    let bare = ml::wide_features(&Flow {
        proto: "udp".into(),
        ..Default::default()
    });
    let known = ml::wide_features(&Flow {
        proto: "udp".into(),
        length: Some(28),
        ttl: Some(1),
        window: Some(0),
        bps: 0,
        ..Default::default()
    });
    assert_eq!((bare[12], bare[14], bare[21]), (0.0, 0.0, 0.0));
    assert_eq!((known[12], known[14], known[21]), (1.0, 1.0, 1.0));
    // A record with rates and no length has its packet size worked out from them.
    let rated = ml::wide_features(&Flow {
        proto: "udp".into(),
        pps: 100,
        bps: 100 * 1000 * 8,
        ..Default::default()
    });
    assert_eq!(rated[12], 1.0);
    assert!(rated[13] > 0.6 && rated[13] < 0.65, "{}", rated[13]);
    assert!(ml::wide_features(&Flow::default())
        .iter()
        .all(|v| v.is_finite()));
    let flags = ml::wide_features(&Flow {
        proto: "tcp".into(),
        flags: "ack,rst".into(),
        sport: 53,
        dport: 40000,
        ..Default::default()
    });
    assert_eq!(
        (flags[7], flags[8], flags[9], flags[10], flags[11]),
        (1.0, 1.0, 0.0, 1.0, 0.0)
    );
}
