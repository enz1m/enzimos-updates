// SPDX-License-Identifier: MIT
use enzimos_updates::{client_status, refresh_network};
use serde_json::json;
#[test]
fn automatic_refresh_defers_unknown_disconnected_or_metered_observations() {
    // Real nmcli output: one block per device, blank-line separated; only
    // connected devices are judged (an unplugged port reports unknown).
    refresh_network::validate(
        b"connected:full\n",
        b"100 (connected)\nno (guessed)\n\n20 (unavailable)\nunknown\n\n100 (connected (externally))\nno\n\n",
    )
    .unwrap();
    // A LAN without internet can still hold the update origin.
    for state in [
        b"connected (site only):limited\n".as_slice(),
        b"connected (local only):none\n",
    ] {
        refresh_network::validate(state, b"100 (connected)\nno\n").unwrap();
    }
    for state in [
        b"disconnected:none\n".as_slice(),
        b"connected (lost):full\n",
        b"connecting:unknown\n",
        b"connected:full\nconnected:full\n",
        b"connected:full\0\n",
        b"",
    ] {
        assert!(refresh_network::validate(state, b"100 (connected)\nno\n").is_err());
    }
    for metered in [
        b"100 (connected)\nyes\n".as_slice(),
        b"100 (connected)\nno\n\n100 (connected)\nyes (guessed)\n",
        b"100 (connected)\nunknown\n",
        b"100 (connected)\nguess-yes\n",
        b"",
        b"20 (unavailable)\nunknown\n",
        b"100 (connected)\n",
        b"100 (connected)\nno\nextra\n",
    ] {
        assert!(refresh_network::validate(b"connected:full\n", metered).is_err());
    }
    let over_limit = "20 (unavailable)\nunknown\n\n".repeat(256) + "100 (connected)\nno\n";
    assert!(refresh_network::validate(b"connected:full\n", over_limit.as_bytes()).is_err());
}
#[test]
fn downloaded_status_binds_exact_channel_sequence_and_wire_digest() {
    let status = json!({"schema":1,"channel":"main","sequence":u64::MAX,"expires":"2030-01-01T00:00:00Z","channel_sha256":"a".repeat(64),"packages":2,"downloaded":true,"cohort":format!("cohort-main-{}",u64::MAX)});
    client_status::validate(&status, "main").unwrap();
    for (field, value) in [
        ("sequence", json!(1)),
        ("cohort", json!("cohort-testing-1")),
        ("channel_sha256", json!("A".repeat(64))),
        ("downloaded", json!(false)),
        ("packages", json!(enzimos_platform::update_limits::MAX_PACKAGES + 1)),
        ("expires", json!("never")),
    ] {
        let mut changed = status.clone();
        changed[field] = value;
        assert!(
            client_status::validate(&changed, "main").is_err(),
            "{field}"
        );
    }
    let mut checked = status;
    checked.as_object_mut().unwrap().remove("cohort");
    checked["downloaded"] = json!(false);
    client_status::validate(&checked, "main").unwrap();
    checked["admitted"] = json!(true);
    assert!(client_status::validate(&checked, "main").is_err());
}
