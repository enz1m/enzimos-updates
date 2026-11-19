// SPDX-License-Identifier: MIT
use enzimos_platform::{
    fd_packet::{Credentials, Message},
    json, memfile,
};
use enzimos_updates::worker_handoff::{self as handoff, Received};
use serde_json::json as value;
#[test]
fn handoff_frame_refuses_nonroot_or_mismatched_kernel_senders_and_unknown_fields() {
    let id = "worker-fixture";
    let sender = Credentials {
        pid: 123,
        uid: 0,
        gid: 0,
    };
    let body = value!({"schema":1,"id":id,"request_sha256":json::sha256(b"request"),
        "client":{"pid":123,"start_ticks":1234,"executable_sha256":json::sha256(b"native-worker")}});
    handoff::frame(&body, &sender, id).unwrap();
    for sender in [
        Credentials {
            pid: 124,
            uid: 0,
            gid: 0,
        },
        Credentials {
            pid: 123,
            uid: 1000,
            gid: 0,
        },
        Credentials {
            pid: 123,
            uid: 0,
            gid: 1000,
        },
    ] {
        assert!(handoff::frame(&body, &sender, id).is_err());
    }
    let mut changed = body.clone();
    changed["restore_authority"] = value!(true);
    assert!(
        handoff::frame(
            &changed,
            &Credentials {
                pid: 123,
                uid: 0,
                gid: 0
            },
            id
        )
        .is_err()
    );
    changed = body;
    changed["client"]["pid"] = value!(true);
    assert!(
        handoff::frame(
            &changed,
            &Credentials {
                pid: 123,
                uid: 0,
                gid: 0
            },
            id
        )
        .is_err()
    );
}
#[test]
#[allow(unsafe_code, reason = "Linux syscall ABI (geteuid).")]
fn privileged_handoff_refusal_drops_every_supplied_descriptor_without_trusting_claimed_root_credentials()
 {
    // This fixture is deliberately unprivileged; it never enters a host Root adapter.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let original = memfile::sealed("handoff-refusal", b"fixture").unwrap();
    let count = || std::fs::read_dir("/proc/self/fd").unwrap().count();
    let before = count();
    let files = (0..handoff::FILES)
        .map(|_| original.try_clone().unwrap().into())
        .collect();
    let message = Message {
        body: b"{}".to_vec(),
        files,
        sender: Credentials {
            pid: std::process::id(),
            uid: 0,
            gid: 0,
        },
    };
    assert!(
        Received::inspect(
            message,
            "worker-fixture",
            "11111111111111111111111111111111"
        )
        .is_err()
    );
    assert_eq!(count(), before);
}
