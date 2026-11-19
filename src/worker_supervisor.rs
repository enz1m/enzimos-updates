// SPDX-License-Identifier: MIT
//! The initial-namespace PID1 service owns execution; the caller owns final cleanup.
use crate::{worker_handoff::Received, worker_runner::Runner, worker_watch::Watch};
use enzimos_platform::{Error, Result, fd_packet::Packet, files, json, packet_socket, require};
use enzimos_policy::{control_record, namespaces, operation, update_worker_record as record};
use enzimos_system_backend::{system_manager::Manager, update_worker_manager};
use serde_json::{Value, json as value};
use std::{
    path::Path,
    time::{Duration, Instant},
};
pub fn checkpoint(context: &mut Received, phase: &str, exit: Option<u8>) -> Result<()> {
    context.recheck()?;
    let id = context.request["id"].as_str().unwrap();
    let mut next = context.journal.clone();
    next["phase"] = value!(phase);
    next["exit_code"] = value!(exit);
    record::transition(Some(&context.journal), &next, id)?;
    let directory = Path::new(operation::CONTROL).join("update-workers");
    let held = files::directory(&directory, Some(0))?;
    let name = format!("{id}.json");
    require(
        control_record::read(
            &held,
            Path::new(&name),
            65536,
            context.snapshot.guard.control_mount_id(),
        )? == context.journal,
        "worker checkpoint journal changed",
    )?;
    files::atomic(
        &directory.join(&name),
        &json::canonical(&next)?,
        0o600,
        Some(0),
        true,
    )?;
    context.snapshot.worker_checkpoint(&next)?;
    context.journal = next;
    context.recheck()
}
pub fn notify(channel: &Packet, id: &str, kind: &str, journal: Option<&Value>) -> Result<()> {
    require(
        matches!(kind, "checkpoint" | "heartbeat") && (kind == "checkpoint") == journal.is_some(),
        "worker notification type refused",
    )?;
    let body = value!({"schema":1,"generation":id,"kind":kind,"journal":journal});
    channel.send(&json::canonical(&body)?, &[], Duration::from_secs(1))
}
pub async fn serve(id: &str) -> Result<()> {
    namespaces::initial()?;
    enzimos_policy::identity::safe_id(id)?;
    let manager = Manager::new().await?;
    let state = update_worker_manager::snapshot(&manager, id)
        .await?
        .ok_or_else(|| Error("worker's PID1 unit is absent".into()))?;
    require(
        state.pid == std::process::id() && matches!(state.active.as_str(), "active" | "activating"),
        "worker is not the exact native service MainPID",
    )?;
    let channel = packet_socket::connect(&record::socket_path(id)?, 0, Duration::from_secs(10))?;
    let invocation = state
        .invocation
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    channel.send(
        &json::canonical(
            &value!({"schema":1,"generation":id,"kind":"ready","invocation":invocation}),
        )?,
        &[],
        Duration::from_secs(1),
    )?;
    let message = channel.receive(4096, crate::worker_handoff::FILES, Duration::from_secs(30))?;
    let context = Received::inspect(message, id, &invocation)
        .map_err(|error| Error(format!("worker handoff inspection: {error}")))?;
    let _watch = Watch::start(&context)
        .map_err(|error| Error(format!("worker lifetime watcher: {error}")))?;
    let started = Instant::now();
    // Validation can be slow; it gets its own bounded thread while this supervisor
    // continues kernel-credentialed heartbeats. Neither thread mutates packages.
    std::thread::scope(|scope| -> Result<()> {
        let verification = scope.spawn(|| crate::worker_preflight::verify(&context));
        while !verification.is_finished() {
            require(
                started.elapsed() < Duration::from_secs(record::RUNTIME_SECONDS),
                "worker preflight deadline",
            )?;
            notify(&channel, id, "heartbeat", None)?;
            std::thread::sleep(Duration::from_millis(200));
        }
        verification
            .join()
            .map_err(|_| Error("worker preflight thread failed".into()))?
            .map_err(|error| Error(format!("worker package preflight: {error}")))?;
        Ok(())
    })?;
    let mut context = context;
    checkpoint(&mut context, "running", None)
        .map_err(|error| Error(format!("worker running checkpoint: {error}")))?;
    notify(&channel, id, "checkpoint", Some(&context.journal))?;
    let mut runner =
        Runner::start(&context).map_err(|error| Error(format!("worker pacman launch: {error}")))?;
    loop {
        require(
            started.elapsed() < Duration::from_secs(record::RUNTIME_SECONDS),
            "worker service execution deadline",
        )?;
        if runner.step(&context)?.is_some() {
            checkpoint(&mut context, "stopping", Some(0))?;
            notify(&channel, id, "checkpoint", Some(&context.journal))?;
            return Ok(());
        }
        notify(&channel, id, "heartbeat", None)?;
        std::thread::sleep(Duration::from_millis(200));
    }
}
