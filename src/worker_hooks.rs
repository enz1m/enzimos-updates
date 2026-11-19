// SPDX-License-Identifier: MIT
//! A hook cannot mutate initial-namespace markers directly from the transaction view.
use crate::worker_handoff::{POLICY, Received};
use enzimos_platform::{Error, Result, fd_packet::Packet, files, json, process_identity, require};
use enzimos_policy::{authority_hook_proxy as proxy, namespaces, update_worker_record};
use serde_json::json as value;
use std::{
    os::fd::{AsFd, AsRawFd},
    path::PathBuf,
    time::Duration,
};
fn stat(pid: u32) -> Result<process_identity::Stat> {
    let body = files::read_kernel(&PathBuf::from(format!("/proc/{pid}/stat")), 8192)?;
    process_identity::parse_stat(
        std::str::from_utf8(&body).map_err(|_| Error("authority hook stat encoding".into()))?,
        pid,
    )
}
#[allow(unsafe_code, reason = "Linux syscall ABI (poll).")]
pub fn handle(
    channel: &Packet,
    context: &Received,
    pacman: &process_identity::Retained,
) -> Result<bool> {
    let mut p = libc::pollfd {
        fd: channel.as_fd().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let result = unsafe { libc::poll(&mut p, 1, 0) };
    require(
        result >= 0 && p.revents & (libc::POLLERR | libc::POLLNVAL) == 0,
        "authority hook channel unavailable",
    )?;
    if p.revents & libc::POLLIN == 0 {
        return Ok(false);
    }
    let message = channel.receive(4096, 0, Duration::from_secs(1))?;
    require(
        message.sender.uid == 0 && message.sender.gid == 0 && message.sender.pid > 1,
        "authority hook Root kernel sender required",
    )?;
    let id = context.request["id"].as_str().unwrap();
    let body = json::decode(&message.body, 4096)?;
    proxy::request_frame(&body, id)?;
    require(
        context.journal["phase"] == "running",
        "authority hook arrived outside running transaction",
    )?;
    context.recheck()?;
    pacman.recheck()?;
    let process = stat(message.sender.pid)?;
    let peer = process_identity::Retained::open(
        process.pid,
        process.start_ticks,
        0,
        &[PathBuf::from(POLICY)],
    )?;
    let command = files::read_kernel(
        &PathBuf::from(format!("/proc/{}/cmdline", process.pid)),
        4096,
    )?;
    require(
        command == format!("{POLICY}\0authority\0hook\0").as_bytes(),
        "authority hook native command changed",
    )?;
    let group = files::read_kernel(
        &PathBuf::from(format!("/proc/{}/cgroup", process.pid)),
        8192,
    )?;
    require(
        group
            .split(|b| *b == b'\n')
            .filter(|row| !row.is_empty())
            .collect::<Vec<_>>()
            == vec![format!("0::/system.slice/{}", update_worker_record::unit(id)?).as_bytes()],
        "authority hook is outside the owned worker cgroup",
    )?;
    for kind in namespaces::KINDS {
        require(
            namespaces::identity(process.pid, kind)?
                == namespaces::identity(pacman.stat.pid, kind)?
                && (*kind == "mnt"
                    || namespaces::identity(process.pid, kind)? == namespaces::identity(2, kind)?),
            "authority hook namespace differs from owned transaction",
        )?;
    }
    let mut parent = process.parent;
    let mut found = false;
    for _ in 0..32 {
        if parent == pacman.stat.pid {
            found = true;
            break;
        }
        require(parent > 1, "authority hook lost its owned pacman ancestry")?;
        parent = stat(parent)?.parent;
    }
    require(found, "authority hook ancestry bound")?;
    peer.recheck()?;
    pacman.recheck()?;
    let marker = enzimos_policy::deferred::defer_if_contended("authority")?;
    peer.recheck()?;
    let reply = value!({"schema":1,"generation":id,"token":body["token"],"status":"deferred","marker":marker});
    channel.send(&json::canonical(&reply)?, &[], Duration::from_secs(1))?;
    Ok(true)
}
