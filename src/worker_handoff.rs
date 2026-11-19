// SPDX-License-Identifier: MIT
//! A Root service accepts only a sealed description-bound handoff from its caller.
use enzimos_platform::{
    Error, Result,
    fd_packet::{Credentials, Message},
    files, json, memfile, mount_identity, process_identity, require,
};
use enzimos_policy::{
    control_record, namespaces, operation, transition_idle::Snapshot,
    update_worker_record as record,
};
use serde_json::{Value, json as value};
use std::{
    fs::File,
    os::{
        fd::{AsFd, AsRawFd},
        unix::fs::MetadataExt,
    },
    path::{Path, PathBuf},
};
pub const FILES: usize = 6;
pub const POLICY: &str = "/usr/lib/enzimos-native/enzimos-policy";
pub fn frame(body: &Value, sender: &Credentials, id: &str) -> Result<()> {
    json::fields(body, "schema id request_sha256 client")?;
    enzimos_policy::identity::safe_id(id)?;
    record::process(&body["client"])?;
    require(
        body["schema"].as_u64() == Some(1)
            && body["id"] == id
            && sender.uid == 0
            && sender.gid == 0
            && body["client"]["pid"].as_u64() == Some(u64::from(sender.pid)),
        "worker handoff sender or generation refused",
    )?;
    enzimos_policy::identity::sha(
        body["request_sha256"]
            .as_str()
            .ok_or_else(|| Error("worker handoff digest missing".into()))?,
    )?;
    Ok(())
}
pub fn directory(file: &File) -> Result<Value> {
    let metadata = file.metadata()?;
    require(
        metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o7022 == 0,
        "worker retained directory authority refused",
    )?;
    Ok(
        value!({"device":metadata.dev(),"inode":metadata.ino(),"mount":mount_identity::id(file.as_fd(), true)?}),
    )
}
fn installed(path: &str, expected: &str) -> Result<File> {
    let parent = files::directory(Path::new(path).parent().unwrap(), Some(0))?;
    let file = files::open_relative(&parent, Path::new(Path::new(path).file_name().unwrap()))?;
    let metadata = file.metadata()?;
    require(
        metadata.uid() == 0
            && metadata.mode() & 0o022 == 0
            && metadata.mode() & 0o111 != 0
            && metadata.nlink() == 1,
        "worker actor installation authority refused",
    )?;
    let bytes = files::read_file(&file, 32 * 1024 * 1024, Some(0), true)?;
    require(
        bytes.starts_with(b"\x7fELF") && json::sha256(&bytes) == expected,
        "worker actor native image changed",
    )?;
    Ok(file)
}
pub(crate) fn actor(value: &Value, path: &str) -> Result<process_identity::Retained> {
    record::process(value)?;
    let pid = value["pid"].as_u64().unwrap() as u32;
    let retained = process_identity::Retained::open(
        pid,
        value["start_ticks"].as_u64().unwrap(),
        0,
        &[PathBuf::from(path)],
    )?;
    let file = installed(path, value["executable_sha256"].as_str().unwrap())?;
    let retained = retained.pin_executable(&file)?;
    for kind in namespaces::KINDS {
        require(
            namespaces::identity(pid, kind)? == namespaces::identity(2, kind)?,
            "worker actor left initial kernel namespace",
        )?;
    }
    retained.recheck()?;
    Ok(retained)
}
fn client_arguments(pid: u32, id: &str) -> Result<()> {
    let body = files::read_kernel(&PathBuf::from(format!("/proc/{pid}/cmdline")), 4096)?;
    require(
        body.ends_with(&[0]),
        "worker client argument terminator missing",
    )?;
    let args = body[..body.len() - 1]
        .split(|b| *b == 0)
        .collect::<Vec<_>>();
    require(
        args.len() == 8
            && args[0] == record::EXECUTABLE.as_bytes()
            && args[1] == b"launch"
            && args[2] == id.as_bytes(),
        "worker client command changed",
    )?;
    for arg in &args[3..] {
        let descriptor = std::str::from_utf8(arg)
            .ok()
            .and_then(|s| s.strip_prefix("/proc/self/fd/"))
            .and_then(|s| s.parse::<u32>().ok());
        require(
            descriptor.is_some_and(|n| n < 1_048_576),
            "worker client descriptor argument refused",
        )?;
    }
    Ok(())
}
pub struct Received {
    pub(crate) apply: enzimos_policy::update_apply_lease::Lease,
    pub request: Value,
    pub journal: Value,
    pub snapshot: Snapshot,
    pub modules: File,
    pub boot_stage: File,
    pub operation_lock: File,
    pub caller: process_identity::Retained,
    pub client: process_identity::Retained,
    pub caller_pidfd: File,
    pub client_pidfd: File,
    sealed_request: File,
}
impl Received {
    /// The service manager adapter must verify this service's invocation before receipt.
    pub fn inspect(message: Message, id: &str, invocation: &str) -> Result<Self> {
        namespaces::initial()?;
        require(
            message.files.len() == FILES,
            "worker handoff descriptor count refused",
        )?;
        let body = json::decode(&message.body, 4096)?;
        frame(&body, &message.sender, id)?;
        let mut descriptors = message.files.into_iter().map(File::from);
        let sealed_request = descriptors.next().unwrap();
        let bytes = memfile::read_sealed(&sealed_request, 65536, 0)?;
        let request = json::decode(&bytes, 65536)?;
        record::execution_request(&request)?;
        require(
            request["id"] == id
                && json::sha256(&json::canonical(&request)?) == body["request_sha256"]
                && request["boot_id"] == operation::boot_id()?,
            "worker sealed request identity changed",
        )?;
        let modules = descriptors.next().unwrap();
        let boot_stage = descriptors.next().unwrap();
        let operation_lock = descriptors.next().unwrap();
        let caller_pidfd = descriptors.next().unwrap();
        let client_pidfd = descriptors.next().unwrap();
        require(
            u64::from(process_identity::pidfd_target(caller_pidfd.as_fd())?)
                == request["caller"]["pid"].as_u64().unwrap()
                && process_identity::pidfd_target(client_pidfd.as_fd())? == message.sender.pid,
            "worker caller/client task descriptors changed",
        )?;
        let caller = actor(&request["caller"], record::caller_image(&request)?)?;
        let client = actor(&body["client"], record::EXECUTABLE)?;
        require(
            client.stat.parent == caller.stat.pid,
            "worker client is not the retained policy caller's child",
        )?;
        client_arguments(client.stat.pid, id)?;
        let guard = enzimos_policy::storage_runtime::Guard::observe()?;
        let records = files::directory(
            &Path::new(operation::CONTROL).join("update-workers"),
            Some(0),
        )?;
        let journal = control_record::read(
            &records,
            Path::new(&format!("{id}.json")),
            65536,
            guard.control_mount_id(),
        )?;
        record::validate(&journal, id)?;
        require(
            journal["phase"] == "handed-off"
                && journal["request"] == request
                && journal["invocation"] == invocation
                && journal["supervisor"]["pid"] == std::process::id(),
            "worker handoff is not the exact durable owned invocation",
        )?;
        let supervisor = actor(&journal["supervisor"], record::EXECUTABLE)?;
        require(
            supervisor.stat.pid == std::process::id() && supervisor.stat.parent == 1,
            "PID1-owned native worker supervisor required",
        )?;
        let group = files::read_kernel(
            &PathBuf::from(format!("/proc/{}/cgroup", std::process::id())),
            8192,
        )?;
        require(
            group
                .split(|b| *b == b'\n')
                .filter(|row| !row.is_empty())
                .collect::<Vec<_>>()
                == vec![format!("0::/system.slice/{}", record::unit(id)?).as_bytes()],
            "worker supervisor kernel cgroup changed",
        )?;
        let snapshot = Snapshot::worker_handoff(&journal)?;
        let apply = enzimos_policy::update_apply_lease::Lease::observe(&request)?;
        let received = Self {
            request,
            apply,
            journal,
            snapshot,
            modules,
            boot_stage,
            operation_lock,
            caller,
            client,
            caller_pidfd,
            client_pidfd,
            sealed_request,
        };
        received.recheck()?;
        Ok(received)
    }
    #[allow(unsafe_code, reason = "Linux syscall ABI (flock).")]
    pub fn recheck(&self) -> Result<()> {
        self.apply.recheck()?;
        namespaces::initial()?;
        self.caller.recheck()?;
        self.client.recheck()?;
        require(
            process_identity::pidfd_target(self.caller_pidfd.as_fd())? == self.caller.stat.pid
                && process_identity::pidfd_target(self.client_pidfd.as_fd())?
                    == self.client.stat.pid,
            "worker caller or client lease ended",
        )?;
        require(
            json::decode(
                &memfile::read_sealed(&self.sealed_request, 65536, 0)?,
                65536,
            )? == self.request,
            "worker sealed request changed",
        )?;
        self.snapshot.recheck()?;
        for (file, name, expected, named) in [
            (
                &self.modules,
                "modules",
                &self.request["module_view"]["alias"],
                PathBuf::from("/run/enzimos/transaction-modules"),
            ),
            (
                &self.boot_stage,
                "boot_stage",
                &self.request["boot_stage"],
                Path::new(operation::STATE)
                    .join("boot-stage")
                    .join(self.request["id"].as_str().unwrap()),
            ),
        ] {
            require(
                directory(file)? == *expected
                    && directory(&files::directory(&named, Some(0))?)? == *expected,
                "worker held or named directory identity changed",
            )?;
            self.caller.require_description(
                file.as_fd(),
                self.request["descriptors"][name].as_u64().unwrap() as u32,
            )?;
        }
        self.caller.require_description(
            self.operation_lock.as_fd(),
            self.request["descriptors"]["operation_lock"]
                .as_u64()
                .unwrap() as u32,
        )?;
        let parent = files::directory(Path::new("/run/enzimos"), Some(0))?;
        let named = files::open_relative(&parent, Path::new("operation.lock"))?;
        let metadata = self.operation_lock.metadata()?;
        require(
            metadata.is_file()
                && metadata.uid() == 0
                && metadata.mode() & 0o7777 == 0o600
                && metadata.nlink() == 1
                && metadata.len() == 0
                && files::identity(&named.metadata()?) == files::identity(&metadata)
                && mount_identity::id(named.as_fd(), true)?
                    == mount_identity::id(self.operation_lock.as_fd(), true)?,
            "worker operation-lock object changed",
        )?;
        enzimos_platform::flock_identity::exclusive(&self.operation_lock)?;
        let result = unsafe { libc::flock(named.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        require(
            result < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EWOULDBLOCK),
            "worker operation lock was not already held",
        )?;
        enzimos_platform::flock_identity::exclusive(&self.operation_lock)?;
        self.snapshot.recheck()
    }
}
