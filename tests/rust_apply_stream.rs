// SPDX-License-Identifier: MIT
use enzimos_updates::apply_runtime::Stream;
use serde_json::{Value, json};
const ID: &str = "api-0123456789abcdef0123456789abcdef";
fn encoded(lines: &[Value]) -> Vec<u8> {
    lines
        .iter()
        .flat_map(|line| {
            let mut bytes = enzimos_platform::json::canonical(line).unwrap();
            bytes.push(b'\n');
            bytes
        })
        .collect()
}
#[test]
fn actual_chunk_boundaries_preserve_live_progress_and_existing_terminal_wire() {
    let phases = [
        json!({"phase":"capturing"}),
        json!({"phase":"transferring"}),
        json!({"phase":"finishing"}),
    ];
    let mut lines = phases.to_vec();
    lines.push(json!({"generation":ID,"status":"prepared-not-rebooted","reboot_requested":false,"installed_qualification":false}));
    let bytes = encoded(&lines);
    for width in [1, 7, 64, bytes.len()] {
        let mut stream = Stream::default();
        let mut observed = Vec::new();
        for chunk in bytes.chunks(width) {
            stream
                .feed(chunk, &mut |phase| {
                    observed.push(phase.clone());
                    Ok(())
                })
                .unwrap();
        }
        assert_eq!(observed, phases);
        assert_eq!(
            stream.finish(true).unwrap(),
            json!({"generation":ID,"status":"prepared-not-rebooted","reboot_requested":false})
        );
    }
    let mut stream = Stream::default();
    stream.feed(&encoded(&[phases[0].clone(),json!({"generation":ID,"status":"up-to-date-no-new-generation","reboot_requested":false})]),&mut |_| Ok(())).unwrap();
    assert_eq!(
        stream.finish(true).unwrap(),
        json!({"generation":ID,"status":"up-to-date","reboot_requested":false})
    );
}
#[test]
fn malformed_reordered_or_failed_policy_output_cannot_become_apply_success() {
    for lines in [
        vec![json!({"phase":"transferring"})],
        vec![json!({"phase":"capturing"}), json!({"phase":"capturing"})],
        vec![json!({"phase":"capturing","extra":true})],
        vec![
            json!({"phase":"capturing"}),
            json!({"generation":ID,"status":"prepared-not-rebooted","reboot_requested":false,"installed_qualification":false}),
        ],
        vec![
            json!({"phase":"capturing"}),
            json!({"generation":ID,"status":"up-to-date-no-new-generation","reboot_requested":true}),
        ],
        vec![
            json!({"phase":"capturing"}),
            json!({"generation":"foreign","status":"up-to-date-no-new-generation","reboot_requested":false}),
        ],
        vec![json!({"error":"failed"}), json!({"phase":"capturing"})],
    ] {
        assert!(
            Stream::default()
                .feed(&encoded(&lines), &mut |_| Ok(()))
                .is_err()
        );
    }
    let mut truncated = Stream::default();
    truncated.feed(b"{\"phase\":", &mut |_| Ok(())).unwrap();
    assert!(truncated.finish(true).is_err());
    let mut failure = Stream::default();
    failure
        .feed(
            &encoded(&[json!({"error":"owned worker failed"})]),
            &mut |_| Ok(()),
        )
        .unwrap();
    assert_eq!(
        failure.finish(false).unwrap_err().to_string(),
        "owned worker failed"
    );
    let mut success = Stream::default();
    success.feed(&encoded(&[json!({"phase":"capturing"}),json!({"generation":ID,"status":"up-to-date-no-new-generation","reboot_requested":false})]),&mut |_| Ok(())).unwrap();
    assert!(success.finish(false).is_err());
    assert!(
        Stream::default()
            .feed(&encoded(&[json!({"phase":"capturing"})]), &mut |_| Err(
                enzimos_platform::Error("consumer closed".into())
            ))
            .is_err()
    );
}
