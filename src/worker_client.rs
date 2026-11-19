// SPDX-License-Identifier: MIT
//! A native child hands descriptions to an independently measured PID1 worker.
use crate::worker_handoff;
use enzimos_platform::{
    Error, Result,
    fd_packet::{Credentials, Packet},
    files, json, memfile,
    packet_socket::Listener,
    process_identity, require,
};
use enzimos_policy::{
    control_record, namespaces, operation, storage_runtime::Guard, update_worker_record as record,
};
use enzimos_system_backend::{
    system_manager::Manager,
    update_worker_manager::{self, Owner},
};
use serde_json::{Value, json as value};
use std::{
    fs::File,
    os::fd::AsFd,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
#[allow(unsafe_code, reason = "Linux syscall ABI (fcntl).")]
fn inherited(path: &str) -> Result<File> {
    let number = path
        .strip_prefix("/proc/self/fd/")
        .and_then(|n| n.parse::<u32>().ok())
        .ok_or_else(|| Error("worker descriptor path refused".into()))?;
    require(
        (3..1_048_576).contains(&number) && path == format!("/proc/self/fd/{number}"),
        "worker descriptor path must be canonical",
    )?;
    // dup preserves the original open description, unlike reopening /proc/fd.
    let raw = unsafe { libc::fcntl(number as i32, libc::F_DUPFD_CLOEXEC, 64) };
    require(raw >= 0, "worker inherited descriptor unavailable")?;
    use std::os::fd::FromRawFd;
    Ok(unsafe { File::from_raw_fd(raw) })
}
fn read_record(guard: &Guard, id: &str) -> Result<Value> {
    guard.recheck()?;
    let held = files::directory(
        &Path::new(operation::CONTROL).join("update-workers"),
        Some(0),
    )?;
    control_record::read(
        &held,
        Path::new(&format!("{id}.json")),
        65536,
        guard.control_mount_id(),
    )
}
fn persist(guard: &Guard, before: &Value, after: &Value, id: &str) -> Result<()> {
    record::transition(Some(before), after, id)?;
    require(
        read_record(guard, id)? == *before,
        "worker client journal changed",
    )?;
    files::atomic(
        &Path::new(operation::CONTROL)
            .join("update-workers")
            .join(format!("{id}.json")),
        &json::canonical(after)?,
        0o600,
        Some(0),
        true,
    )?;
    require(
        read_record(guard, id)? == *after,
        "worker client checkpoint readback changed",
    )
}
pub fn notification(body: &Value, sender: &Credentials, id: &str, pid: u32) -> Result<()> {
    json::fields(body, "schema generation kind journal")?;
    require(
        body["schema"].as_u64() == Some(1)
            && body["generation"] == id
            && sender.pid == pid
            && sender.uid == 0
            && sender.gid == 0,
        "worker notification sender or generation changed",
    )?;
    match body["kind"].as_str() {
        Some("heartbeat") => require(
            body["journal"].is_null(),
            "heartbeat cannot carry a checkpoint",
        ),
        Some("checkpoint") => record::validate(&body["journal"], id),
        _ => Err(Error("worker notification type refused".into())),
    }
}
async fn receive(
    channel: &Packet,
    guard: &Guard,
    owner: &Owner,
    request: &Value,
    initial: Value,
) -> Result<Vec<Value>> {
    let id = request["id"].as_str().unwrap();
    let mut journal = initial.clone();
    let mut history = vec![initial];
    let started = Instant::now();
    loop {
        require(
            started.elapsed() <= Duration::from_secs(record::RUNTIME_SECONDS),
            "worker client execution deadline",
        )?;
        let message = channel.receive(65536, 0, Duration::from_secs(5))?;
        let body = json::decode(&message.body, 65536)?;
        notification(&body, &message.sender, id, owner.state.pid)?;
        guard.recheck()?;
        if body["kind"] == "heartbeat" {
            continue;
        }
        let next = body["journal"].clone();
        record::transition(Some(&journal), &next, id)?;
        require(
            matches!(next["phase"].as_str(), Some("running" | "stopping"))
                && next["request"] == *request
                && read_record(guard, id)? == next,
            "worker receipt is not the exact durable checkpoint",
        )?;
        journal = next.clone();
        history.push(next);
        if journal["phase"] == "stopping" {
            return Ok(history);
        }
    }
}
pub async fn launch(id: &str, paths: &[String]) -> Result<Value> {
    namespaces::initial()?;
    enzimos_policy::identity::safe_id(id)?;
    require(paths.len() == 5, "worker launch descriptor count")?;
    let inherited = paths
        .iter()
        .map(|p| inherited(p))
        .collect::<Result<Vec<_>>>()?;
    let request = json::decode(&memfile::read_sealed(&inherited[0], 65536, 0)?, 65536)?;
    record::execution_request(&request)?;
    require(
        request["id"] == id && request["boot_id"] == operation::boot_id()?,
        "worker launch request changed",
    )?;
    let caller = worker_handoff::actor(&request["caller"], record::caller_image(&request)?)?;
    require(
        process_identity::pidfd_target(inherited[4].as_fd())? == caller.stat.pid,
        "worker launch caller descriptor changed",
    )?;
    let body = files::read_kernel(
        &PathBuf::from(format!("/proc/{}/stat", std::process::id())),
        8192,
    )?;
    let task = process_identity::parse_stat(
        std::str::from_utf8(&body).map_err(|_| Error("worker client stat encoding".into()))?,
        std::process::id(),
    )?;
    require(
        task.parent == caller.stat.pid,
        "worker launch original caller ancestry changed",
    )?;
    let installed = files::read(
        Path::new(record::EXECUTABLE),
        32 * 1024 * 1024,
        Some(0),
        true,
    )?;
    require(
        installed.starts_with(b"\x7fELF"),
        "worker client native installation required",
    )?;
    let identity = value!({"pid":task.pid,"start_ticks":task.start_ticks,"executable_sha256":json::sha256(&installed)});
    let client = worker_handoff::actor(&identity, record::EXECUTABLE)?;
    let guard = Guard::observe()?;
    let initial = read_record(&guard, id)?;
    record::validate(&initial, id)?;
    require(
        initial["phase"] == "starting" && initial["request"] == request,
        "worker launch requires exact fresh starting receipt",
    )?;
    let socket = record::socket_path(id)?;
    files::ensure_directory(socket.parent().unwrap().parent().unwrap(), 0o700, 0)?;
    let _directory = files::create_directory(socket.parent().unwrap(), 0o700, 0)?;
    let listener = Listener::bind(&socket, 0)?;
    let manager = Manager::new().await?;
    caller.recheck()?;
    client.recheck()?;
    let owner = update_worker_manager::start(&manager, id).await?;
    let outcome = async {
        let channel = listener.accept(Duration::from_secs(10))?;
        let ready = channel.receive(4096, 0, Duration::from_secs(5))?;
        let ready_body = json::decode(&ready.body, 4096)?;
        json::fields(&ready_body, "schema generation kind invocation")?;
        let invocation = owner.state.invocation.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        require(ready.sender.pid == owner.state.pid && ready.sender.uid == 0 && ready.sender.gid == 0
            && ready_body == value!({"schema":1,"generation":id,"kind":"ready","invocation":invocation}),
            "worker ready packet differs from measured PID1 owner")?;
        owner.recheck()?;
        caller.recheck()?;
        client.recheck()?;
        let mut next = initial.clone();
        next["phase"] = value!("handed-off");
        next["supervisor"] = value!({"pid":owner.state.pid,"start_ticks":owner.process.stat.start_ticks,"executable_sha256":owner.executable_sha256});
        next["invocation"] = value!(invocation);
        persist(&guard, &initial, &next, id)?;
        let frame = value!({"schema":1,"id":id,"request_sha256":next["request_sha256"],"client":identity});
        let descriptors = [inherited[0].as_fd(), inherited[1].as_fd(), inherited[2].as_fd(), inherited[3].as_fd(), inherited[4].as_fd(), client.pidfd()];
        channel.send(&json::canonical(&frame)?, &descriptors, Duration::from_secs(5))?;
        receive(&channel, &guard, &owner, &request, next).await
    }.await;
    // Whole-unit emptiness is required even after successful pacman exit.
    let stopped = update_worker_manager::stop(&manager, id, &owner).await;
    let mut history = outcome?;
    stopped?;
    caller.recheck()?;
    client.recheck()?;
    let prior = history.last().unwrap();
    require(
        prior["phase"] == "stopping" && prior["exit_code"] == 0,
        "worker completion lacks successful stopping checkpoint",
    )?;
    let mut terminal = prior.clone();
    terminal["phase"] = value!("complete");
    persist(&guard, prior, &terminal, id)?;
    history.push(terminal);
    Ok(value!({"schema":1,"generation":id,"checkpoints":history}))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn notifications_reject_spoofing_and_descriptor_paths_are_canonical() {
        let mut body = value!({"schema":1,"generation":"g1","kind":"heartbeat","journal":null});
        let root = Credentials {
            pid: 42,
            uid: 0,
            gid: 0,
        };
        assert!(notification(&body, &root, "g1", 42).is_ok());
        assert!(notification(&body, &root, "g1", 43).is_err());
        assert!(
            notification(
                &body,
                &Credentials {
                    pid: 42,
                    uid: 1000,
                    gid: 0
                },
                "g1",
                42
            )
            .is_err()
        );
        body["journal"] = value!({});
        assert!(notification(&body, &root, "g1", 42).is_err());
        for path in [
            "/proc/self/fd/+3",
            "/proc/self/fd/03",
            "/proc/self/fd/0",
            "/proc/1/fd/3",
            "3",
        ] {
            assert!(inherited(path).is_err());
        }
    }
}
