// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Opt-in lifecycle, robustness, host-path, network, proxy, port-forwarding, and exec-environment
//! proofs with a separately supplied native library and guest.
//!
//! The tests need `EDGE_AGENT_TEST_OPENVMM`, `EDGE_AGENT_TEST_KERNEL`, `EDGE_AGENT_TEST_INITRD`,
//! `EDGE_AGENT_TEST_IMAGE`, `EDGE_AGENT_TEST_LIBRARY`, and the approved `EDGE_AGENT_TEST_SHA256`.
//! `EDGE_AGENT_TEST_HYPERVISOR` selects `whp`, `mshv`, or `kvm`, and defaults to `whp` on Windows.
//! `EDGE_AGENT_TEST_CPU_PROFILE=host` boots the guests on a host CPU profile, for hosts that no
//! built-in profile serves; the default, `auto`, uses the built-in profile.
//! The host-path, network, proxy, port-forwarding, and exec-environment tests also need `python3`
//! in the image. `registered_references_are_pulled_once_and_staged` checks a registry image only
//! when `EDGE_AGENT_TEST_IMAGE_REF` names one, with `EDGE_AGENT_TEST_BUNDLE`, a runtime bundle with
//! the image tool, and `EDGE_AGENT_TEST_BUNDLE_SHA256`, the SHA-256 of its `SOURCE-MANIFEST.json`.
//! The `image_cache_capacity_` tests also inspect persisted registrations. Their reference tests
//! need the runtime bundle and access to the Azure Linux and CBL-Mariner public core images.
//! The `platform_snapshots_` tests need a library that captures and restores platform templates,
//! and a shell-equipped image larger than 1 MiB. Matching the sandbox ABI alone is not enough.
//! Run the tests one at a time so that the check for leftover OpenVMM processes is
//! exact, and optimized, since creating a backend hashes the runtime files and registering an
//! image hashes and copies the image:
//! `cargo test --release --features agent --test agent_guest -- --ignored --test-threads=1`.
#![cfg(feature = "agent")]

use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::{BufRead, BufReader, ErrorKind, PipeReader, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use aci_edge_sandboxes::agent::{
    AgentBackend, AgentConfig, BundleSource, CpuProfile, DisabledReason, HostInfo, Hypervisor,
    ImageDigest, ImageId, PlatformSnapshots, PlatformSnapshotsInfo, RegisteredImage, RuntimeFiles,
    RuntimeSource, SandboxDefaults, SetupConfig, TemplateState,
};
use aci_edge_sandboxes::nvx::guest_path;
use aci_edge_sandboxes::{
    Access, AciEdgeSandbox, BootMode, ColdReason, EgressPolicy, Error, ErrorCode, ExecFailure,
    ExecOutcome, ExecOutput, ExecRequest, FilesystemPolicy, ForwardProtocol, HostLoopbackForward,
    ImageSource, NetworkPeer, NetworkPolicy, NetworkRule, Protocol, ProvisionRequest, Result,
    SandboxId, SandboxSpec, StartResult, StdinMode, StopResult, TemplateClass, TemplateGeneration,
};

const HELPER_STATE: &str = "EDGE_AGENT_TEST_HELPER_STATE";
const HELPER_SANDBOX: &str = "EDGE_AGENT_TEST_HELPER_SANDBOX";
/// Hashing the test image took most of a second of every start before images were registered.
const MAX_START_OVERHEAD: Duration = Duration::from_millis(500);

fn required(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| panic!("{name} must be set")))
}

fn approved_digest() -> [u8; 32] {
    digest_from("EDGE_AGENT_TEST_SHA256")
}

/// Returns the SHA-256 digest that the environment variable `name` holds as hexadecimal digits.
fn digest_from(name: &str) -> [u8; 32] {
    let hex = std::env::var(name).unwrap_or_else(|_| panic!("{name} must be set"));
    assert_eq!(hex.len(), 64, "{name} must contain 64 digits");
    let mut digest = [0u8; 32];
    for (index, value) in digest.iter_mut().enumerate() {
        *value = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
            .unwrap_or_else(|_| panic!("{name} must be hexadecimal"));
    }
    digest
}

/// Returns the SHA-256 digest of the file at `path`.
fn sha256_of(path: &Path) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut file = std::fs::File::open(path).unwrap();
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        match file.read(&mut buffer).unwrap() {
            0 => break hasher.finalize().into(),
            read => hasher.update(&buffer[..read]),
        }
    }
}

/// Checks that the file at `staged` is the raw disk of the image registered from `registered`:
/// its bytes without the footer of a fixed VHD, comparing their first and last mebibyte.
fn assert_raw_copy(registered: &Path, staged: &Path) {
    const FOOTER: u64 = 512;
    let length = std::fs::metadata(registered).unwrap().len();
    let mut source = std::fs::File::open(registered).unwrap();
    let mut footer = [0; FOOTER as usize];
    let fixed_vhd = if length >= FOOTER {
        source.seek(SeekFrom::End(-(FOOTER as i64))).unwrap();
        source.read_exact(&mut footer).unwrap();
        // A fixed VHD's footer starts with its cookie and gives disk type 2 at offset 60.
        footer.starts_with(b"conectix") && footer[60..64] == 2u32.to_be_bytes()
    } else {
        false
    };
    let disk = if fixed_vhd { length - FOOTER } else { length };
    assert_eq!(
        std::fs::metadata(staged).unwrap().len(),
        disk,
        "{}",
        staged.display()
    );
    let mut copy = std::fs::File::open(staged).unwrap();
    let span = disk.min(1 << 20);
    for start in [0, disk - span] {
        let read = |file: &mut std::fs::File| {
            let mut bytes = vec![0; usize::try_from(span).unwrap()];
            file.seek(SeekFrom::Start(start)).unwrap();
            file.read_exact(&mut bytes).unwrap();
            bytes
        };
        assert!(
            read(&mut source) == read(&mut copy),
            "{} differs from {} at offset {start}",
            staged.display(),
            registered.display()
        );
    }
}

/// Returns the hypervisor that `EDGE_AGENT_TEST_HYPERVISOR` names, which defaults to WHP on Windows.
fn hypervisor() -> Hypervisor {
    match std::env::var("EDGE_AGENT_TEST_HYPERVISOR") {
        Ok(name) => name
            .parse()
            .unwrap_or_else(|error| panic!("EDGE_AGENT_TEST_HYPERVISOR: {error}")),
        Err(_) if cfg!(windows) => Hypervisor::Whp,
        Err(_) => panic!("EDGE_AGENT_TEST_HYPERVISOR must name the hypervisor, such as mshv"),
    }
}

/// Returns the CPU profile that `EDGE_AGENT_TEST_CPU_PROFILE` selects: a host CPU profile (`host`)
/// or the built-in profile of the host's CPU (`auto`, the default).
fn cpu_profile() -> CpuProfile {
    match std::env::var("EDGE_AGENT_TEST_CPU_PROFILE") {
        Ok(name) if name == "host" => CpuProfile::Host,
        Ok(name) if name == "auto" => CpuProfile::Auto,
        Ok(name) => panic!("EDGE_AGENT_TEST_CPU_PROFILE must be auto or host, not {name:?}"),
        Err(_) => CpuProfile::Auto,
    }
}

/// Returns the test configuration for `image`, with sandbox state under `state`.
fn native_config(state: &Path, image: &Path) -> AgentConfig {
    let runtime = RuntimeSource::Files(RuntimeFiles {
        openvmm: required("EDGE_AGENT_TEST_OPENVMM"),
        kernel: required("EDGE_AGENT_TEST_KERNEL"),
        initrd: required("EDGE_AGENT_TEST_INITRD"),
        approved_sha256: None,
    });
    let image = std::path::absolute(image).unwrap();
    let setup = SetupConfig::new(state, runtime)
        .with_hypervisor(hypervisor())
        .with_cpu_profile(cpu_profile())
        .with_defaults(SandboxDefaults::default().with_image(ImageSource::Path(image)));
    AgentConfig::new(
        setup,
        required("EDGE_AGENT_TEST_LIBRARY"),
        approved_digest(),
    )
}

/// Returns `config` with its setup changed by `adjust`.
fn adjusted(mut config: AgentConfig, adjust: impl FnOnce(&mut SetupConfig)) -> AgentConfig {
    adjust(&mut config.setup);
    config
}

/// The explicit runtime files of a test setup.
fn runtime_files(setup: &mut SetupConfig) -> &mut RuntimeFiles {
    match &mut setup.runtime {
        RuntimeSource::Files(files) => files,
        _ => unreachable!("the tests name their runtime files"),
    }
}

fn backend_with(
    state: &Path,
    guest_debug: bool,
    adjust: impl FnOnce(&mut SetupConfig),
) -> Arc<AgentBackend> {
    let config = adjusted(
        native_config(state, &required("EDGE_AGENT_TEST_IMAGE")),
        |setup| {
            setup.diagnostics.guest_debug = guest_debug;
            adjust(setup);
        },
    );
    Arc::new(AgentBackend::new(config).unwrap())
}

fn backend(state: &Path) -> Arc<AgentBackend> {
    backend_with(state, false, |_| {})
}

/// Copies the test image into `state`, so that a test can change the copy.
fn copied_image(state: &Path) -> PathBuf {
    let image = state.join("image.vhd");
    std::fs::copy(required("EDGE_AGENT_TEST_IMAGE"), &image).unwrap();
    image
}

/// Moves a file's modification time without changing its content.
fn touch(path: &Path) {
    let file = std::fs::File::options().write(true).open(path).unwrap();
    let modified = file.metadata().unwrap().modified().unwrap();
    file.set_modified(modified + Duration::from_secs(2))
        .unwrap();
}

/// Lets the owner write a read-only file, so that a test can change it.
fn make_writable(path: &Path) {
    let mut permissions = std::fs::metadata(path).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(permissions.mode() | 0o200);
    }
    // Windows records only the read-only attribute, which this clears.
    #[cfg(windows)]
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(path, permissions).unwrap();
}

/// Lists the OpenVMM processes running on this host, failing if they cannot be listed.
fn openvmm_processes() -> BTreeSet<u32> {
    let executable = required("EDGE_AGENT_TEST_OPENVMM");
    let name = executable
        .file_stem()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    #[cfg(windows)]
    let output = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("[Diagnostics.Process]::GetProcessesByName('{name}') | ForEach-Object Id"),
        ])
        .output()
        .unwrap();
    #[cfg(not(windows))]
    let output = Command::new("pgrep").args(["-x", &name]).output().unwrap();
    // pgrep exits with 1 when no process matches.
    assert!(
        output.status.success() || (cfg!(not(windows)) && output.status.code() == Some(1)),
        "cannot list OpenVMM processes: {output:?}"
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            line.parse()
                .unwrap_or_else(|_| panic!("unexpected process ID {line:?}"))
        })
        .collect()
}

/// Fails if an OpenVMM process that was not running before the test is still running.
fn assert_no_new_openvmm(before: &BTreeSet<u32>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let leaked: Vec<u32> = openvmm_processes().difference(before).copied().collect();
        if leaked.is_empty() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "OpenVMM processes {leaked:?} outlived their sandboxes"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

/// Terminates a process abruptly, as a crash would.
fn kill_process(pid: u32) {
    #[cfg(windows)]
    let status = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("Stop-Process -Id {pid} -Force -ErrorAction Stop"),
        ])
        .status()
        .unwrap();
    #[cfg(not(windows))]
    let status = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success(), "cannot kill process {pid}: {status}");
}

/// Stops and removes a sandbox when a test ends, printing its diagnostics if the test failed.
struct Cleanup<'a> {
    client: &'a AciEdgeSandbox,
    backend: &'a AgentBackend,
    id: SandboxId,
    armed: bool,
}

impl Cleanup<'_> {
    fn release(mut self) -> SandboxId {
        self.armed = false;
        self.id.clone()
    }
}

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if thread::panicking() {
            let read = |path: PathBuf| {
                std::fs::read_to_string(&path)
                    .unwrap_or_else(|error| format!("cannot read {}: {error}", path.display()))
            };
            eprintln!(
                "sandbox {}\nOpenVMM log: {}\nguest console: {}\nOpenVMM outcome: {}",
                self.id,
                read(self.backend.log_path(&self.id)),
                read(self.backend.console_log_path(&self.id)),
                read(self.backend.outcome_report_path(&self.id)),
            );
        }
        let _ = self.client.stop(&self.id);
        let _ = self.client.deprovision(&self.id);
    }
}

fn provision<'a>(client: &'a AciEdgeSandbox, backend: &'a AgentBackend) -> Cleanup<'a> {
    provision_with(client, backend, &ProvisionRequest::new())
}

fn provision_with<'a>(
    client: &'a AciEdgeSandbox,
    backend: &'a AgentBackend,
    request: &ProvisionRequest,
) -> Cleanup<'a> {
    provision_spec(client, backend, request, &SandboxSpec::new())
}

fn provision_spec<'a>(
    client: &'a AciEdgeSandbox,
    backend: &'a AgentBackend,
    request: &ProvisionRequest,
    spec: &SandboxSpec,
) -> Cleanup<'a> {
    let id = client.provision_with(request, spec).unwrap().sandbox_id;
    Cleanup {
        client,
        backend,
        id,
        armed: true,
    }
}

/// Provisions a sandbox for `request` and starts it.
fn started<'a>(
    client: &'a AciEdgeSandbox,
    backend: &'a AgentBackend,
    request: &ProvisionRequest,
) -> Cleanup<'a> {
    let sandbox = provision_with(client, backend, request);
    client.start(&sandbox.id).unwrap();
    sandbox
}

fn exec(client: &AciEdgeSandbox, id: &SandboxId, request: &ExecRequest) -> ExecOutput {
    client
        .exec(id, request)
        .and_then(|execution| execution.wait_with_output())
        .unwrap_or_else(|error| panic!("{request:?} failed: {error}"))
}

fn assert_prints(client: &AciEdgeSandbox, id: &SandboxId, text: &str) {
    let output = exec(
        client,
        id,
        &ExecRequest::command_line(format!("printf %s {text}")),
    );
    assert_eq!(output.outcome, ExecOutcome::Exited(0), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), text);
}

/// Runs `argv` in the guest without a shell, so that paths need no quoting.
fn run(client: &AciEdgeSandbox, id: &SandboxId, argv: &[&str]) -> ExecOutput {
    exec(client, id, &ExecRequest::argv(argv.iter().copied()))
}

/// A shell command that starts a background heartbeat, which rewrites `file` every second, then
/// prints `ready` and runs `foreground`.
fn heartbeat(file: &str, foreground: &str) -> String {
    format!(
        "rm -f {file}; (i=0; while :; do i=$((i+1)); echo $i > {file}; sleep 1; done) & \
         while [ ! -s {file} ]; do :; done; echo ready; {foreground}"
    )
}

/// Reads the `ready` line of a [`heartbeat`] command.
fn await_ready(stdout: &mut PipeReader) {
    let mut ready = [0u8; 6];
    stdout.read_exact(&mut ready).unwrap();
    assert_eq!(&ready, b"ready\n");
}

/// Asserts that nothing rewrites `file` any more, so that no workload outlived its execution.
fn assert_stopped(client: &AciEdgeSandbox, id: &SandboxId, file: &str) {
    let output = exec(
        client,
        id,
        &ExecRequest::command_line(format!(
            "a=$(cat {file} 2>/dev/null); sleep 2; b=$(cat {file} 2>/dev/null); \
             if [ \"$a\" = \"$b\" ]; then echo stopped; else echo running; fi"
        )),
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "stopped",
        "a workload still rewrites {file}"
    );
}

fn percentile(mut samples: Vec<Duration>, percent: usize) -> Duration {
    samples.sort();
    samples[(samples.len() - 1) * percent / 100]
}

/// The resident memory of this test process.
fn resident_bytes() -> u64 {
    #[cfg(windows)]
    {
        let output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("(Get-Process -Id {}).WorkingSet64", std::process::id()),
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .unwrap()
    }
    #[cfg(not(windows))]
    {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let kib = status
            .lines()
            .find_map(|line| line.strip_prefix("VmRSS:"))
            .unwrap()
            .trim()
            .trim_end_matches("kB")
            .trim();
        kib.parse::<u64>().unwrap() * 1024
    }
}

/// Returns the request that runs a Python program with `args` in the guest.
fn python_request(program: &str, args: &[&str]) -> ExecRequest {
    let mut argv = vec!["/bin/sh", "-c", "exec python3 -c \"$@\"", "sh", program];
    argv.extend_from_slice(args);
    ExecRequest::argv(argv).with_timeout(Duration::from_secs(120))
}

/// Runs a Python program with `args` in the guest and returns what it printed.
fn python(client: &AciEdgeSandbox, id: &SandboxId, program: &str, args: &[&str]) -> String {
    let output = exec(client, id, &python_request(program, args));
    assert_eq!(output.outcome, ExecOutcome::Exited(0), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// The guest path of an existing host path, which mappings derive from the resolved path.
fn guest(path: &Path) -> String {
    resolved_guest_path(path).unwrap()
}

/// Resolves existing paths before translation; missing paths are translated as written.
fn resolved_guest_path(path: &Path) -> Option<String> {
    match path.canonicalize() {
        Ok(canonical) => guest_path(&canonical),
        Err(_) => guest_path(path),
    }
}

#[test]
fn mapped_guest_paths_resolve_existing_relative_paths() {
    let current = std::env::current_dir().unwrap();
    let directory = tempfile::tempdir_in(&current).unwrap();
    let child = directory.path().join("child");
    std::fs::create_dir(&child).unwrap();
    let relative = child.strip_prefix(&current).unwrap().join("..");
    assert_eq!(
        resolved_guest_path(&relative),
        guest_path(&directory.path().canonicalize().unwrap())
    );
    assert!(resolved_guest_path(&relative).is_some());
}

#[test]
fn mapped_guest_paths_preserve_missing_and_invalid_path_results() {
    let directory = tempfile::tempdir().unwrap();
    let missing = directory.path().join("missing");
    assert_eq!(resolved_guest_path(&missing), guest_path(&missing));
    assert!(resolved_guest_path(&missing).is_some());
    assert_eq!(resolved_guest_path(&missing.join("child").join("..")), None);
    let relative = Path::new(directory.path().file_name().unwrap()).join("missing");
    assert_eq!(resolved_guest_path(&relative), None);
}

#[cfg(unix)]
#[test]
fn mapped_guest_paths_reject_non_utf8_names() {
    use std::os::unix::ffi::OsStrExt;
    let directory = tempfile::tempdir().unwrap();
    let path = directory
        .path()
        .join(std::ffi::OsStr::from_bytes(b"bad-\xff"));
    std::fs::create_dir(&path).unwrap();
    assert_eq!(resolved_guest_path(&path), None);
}

#[cfg(windows)]
#[test]
fn mapped_guest_paths_reject_network_paths() {
    assert_eq!(
        resolved_guest_path(Path::new(r"\\localhost\invalid-share\missing")),
        None
    );
}

fn forced(stopped: &StopResult) -> Option<bool> {
    stopped
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("forced"))
        .and_then(serde_json::Value::as_bool)
}

/// Fails if the boot-console capture reported an error.
fn assert_console_captured(stopped: &StopResult) {
    assert!(
        stopped
            .metadata
            .as_ref()
            .is_none_or(|metadata| !metadata.contains_key("consoleError")),
        "{:?}",
        stopped.metadata
    );
}

fn assert_graceful(stopped: Result<StopResult>) {
    let stopped = stopped.unwrap();
    assert_eq!(forced(&stopped), Some(false), "{:?}", stopped.metadata);
    assert_console_captured(&stopped);
}

fn failure<T>(result: Result<T>) -> ErrorCode {
    match result {
        Ok(_) => panic!("the operation unexpectedly succeeded"),
        Err(error) => error.code(),
    }
}

/// Fails unless `result` is a `BackendUnavailable` error whose message contains `expected`.
fn assert_unavailable<T>(result: Result<T>, expected: &str) {
    match result {
        Ok(_) => {
            panic!("the operation unexpectedly succeeded instead of failing with {expected:?}")
        }
        Err(error) => {
            assert_eq!(error.code(), ErrorCode::BackendUnavailable, "{error}");
            assert!(error.message().contains(expected), "{error}");
        }
    }
}

/// Starts a sandbox and returns the time that the call spent outside the guest boot.
fn start_overhead(client: &AciEdgeSandbox, id: &SandboxId) -> Duration {
    let called = Instant::now();
    let started = client.start(id).unwrap();
    let total = called.elapsed();
    let boot = started
        .metadata
        .as_ref()
        .and_then(|metadata| metadata.get("bootMilliseconds"))
        .and_then(serde_json::Value::as_u64)
        .unwrap();
    total.saturating_sub(Duration::from_millis(boot))
}

fn start_in_helper(state: &Path, id: &SandboxId) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args([
            "helper_starts_a_sandbox_in_another_process",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(HELPER_STATE, state)
        .env(HELPER_SANDBOX, id.as_str())
        .stdin(Stdio::null())
        .spawn()
        .unwrap()
}

fn platform_snapshot_config(state: &Path) -> AgentConfig {
    adjusted(
        native_config(state, &required("EDGE_AGENT_TEST_IMAGE")),
        |setup| {
            setup.platform_snapshots = Some(PlatformSnapshots::new(2, 512));
        },
    )
}

fn platform_snapshot_network_request() -> ProvisionRequest {
    let mut policy = NetworkPolicy::deny_all();
    // Deny-all alone needs no NIC; permit a TEST-NET endpoint without contacting it.
    policy
        .egress
        .allow
        .push(NetworkRule::to("192.0.2.1").on_port(Protocol::Tcp, 443));
    ProvisionRequest::new().with_network(policy)
}

fn ready_platform_templates(backend: &AgentBackend) -> &PlatformSnapshotsInfo {
    let info = backend
        .info()
        .platform_snapshots
        .as_ref()
        .expect("an enabled snapshot host must report its templates");
    assert_eq!(info.disabled_reason, None, "{info:?}");
    assert_eq!(info.templates.len(), 2, "{info:?}");
    for class in [TemplateClass::NoNic, TemplateClass::Nic] {
        let templates: Vec<_> = info
            .templates
            .iter()
            .filter(|template| template.class == class)
            .collect();
        assert_eq!(templates.len(), 1, "{info:?}");
        let template = templates[0];
        assert_eq!(template.state, TemplateState::Ready, "{template:?}");
        assert!(template.key.is_some(), "{template:?}");
        assert!(
            template.generation.is_some_and(|generation| generation > 0),
            "{template:?}"
        );
        assert!(template.captured_at.is_some(), "{template:?}");
        assert_eq!(template.last_error, None, "{template:?}");
    }
    assert_ne!(info.templates[0].key, info.templates[1].key);
    info
}

#[track_caller]
fn assert_platform_clone(
    backend: &AgentBackend,
    started: &StartResult,
    class: TemplateClass,
) -> TemplateGeneration {
    assert_eq!(
        started.boot_mode().unwrap(),
        Some(BootMode::Clone),
        "{started:?}"
    );
    assert_eq!(started.cold_reason().unwrap(), None, "{started:?}");
    let generation = started
        .template()
        .unwrap()
        .expect("a clone must name its template");
    assert_eq!(generation.class, class, "{started:?}");
    let template = ready_platform_templates(backend)
        .templates
        .iter()
        .find(|template| template.class == class)
        .unwrap();
    assert_eq!(Some(generation.key), template.key, "{started:?}");
    assert_eq!(
        Some(generation.generation),
        template.generation,
        "{started:?}"
    );
    generation
}

#[track_caller]
fn assert_platform_cold(started: &StartResult, reason: Option<ColdReason>) {
    assert_eq!(
        started.boot_mode().unwrap(),
        Some(BootMode::Cold),
        "{started:?}"
    );
    assert_eq!(started.cold_reason().unwrap(), reason, "{started:?}");
    assert_eq!(started.template().unwrap(), None, "{started:?}");
}

#[track_caller]
fn assert_snapshot_command(client: &AciEdgeSandbox, id: &SandboxId, command: &str, stdout: &[u8]) {
    let output = exec(client, id, &ExecRequest::command_line(command));
    assert_eq!(output.outcome, ExecOutcome::Exited(0), "{output:?}");
    assert_eq!(output.stdout, stdout, "{output:?}");
}

fn assert_snapshot_memory(client: &AciEdgeSandbox, id: &SandboxId, memory_mib: u64) {
    let output = exec(
        client,
        id,
        &ExecRequest::command_line(
            "while read name value unit; do \
             if [ \"$name\" = MemTotal: ]; then printf '%s' \"$value\"; break; fi; \
             done < /proc/meminfo",
        ),
    );
    assert_eq!(output.outcome, ExecOutcome::Exited(0), "{output:?}");
    let kib = std::str::from_utf8(&output.stdout)
        .unwrap()
        .trim()
        .parse::<u64>()
        .unwrap();
    // Allow Linux's reserved memory, but not a missing 128 MiB memory block.
    assert!(
        kib > (memory_mib - 128) * 1024 && kib <= memory_mib * 1024,
        "restored guest exposes {kib} KiB for a {memory_mib} MiB sandbox"
    );
}

#[test]
#[ignore = "requires an approved native library, shell-equipped image, and a hypervisor"]
fn platform_snapshots_omitted_or_disabled_start_cold() {
    let before = openvmm_processes();
    for snapshots in [None, Some(PlatformSnapshots::disabled())] {
        let state = tempfile::tempdir().unwrap();
        let backend = Arc::new(
            AgentBackend::new(adjusted(
                native_config(state.path(), &required("EDGE_AGENT_TEST_IMAGE")),
                |setup| setup.platform_snapshots = snapshots,
            ))
            .unwrap(),
        );
        assert_eq!(backend.info().platform_snapshots, None);
        let client = AciEdgeSandbox::from_shared(backend.clone());
        let sandbox = provision(&client, &backend);
        assert_platform_cold(&client.start(&sandbox.id).unwrap(), None);
        assert_prints(&client, &sandbox.id, "cold");
        assert_graceful(client.stop(&sandbox.id));
        client.deprovision(&sandbox.release()).unwrap();
    }
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires platform snapshot capture/restore, a shell-equipped image, and a hypervisor"]
fn platform_snapshots_capture_and_restore_both_network_classes() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = Arc::new(AgentBackend::new(platform_snapshot_config(state.path())).unwrap());
    ready_platform_templates(&backend);
    let client = AciEdgeSandbox::from_shared(backend.clone());
    for (class, request, network) in [
        (
            TemplateClass::NoNic,
            ProvisionRequest::new(),
            b"".as_slice(),
        ),
        (
            TemplateClass::NoNic,
            ProvisionRequest::new().with_network(NetworkPolicy::deny_all()),
            b"".as_slice(),
        ),
        (
            TemplateClass::Nic,
            platform_snapshot_network_request(),
            b"nic".as_slice(),
        ),
    ] {
        let sandbox = provision_with(&client, &backend, &request);
        assert_platform_clone(&backend, &client.start(&sandbox.id).unwrap(), class);
        assert_snapshot_command(
            &client,
            &sandbox.id,
            "for device in /sys/class/net/*/device; do \
             if [ -e \"$device\" ]; then printf nic; fi; done",
            network,
        );
        assert_prints(&client, &sandbox.id, "cloned");
        assert_graceful(client.stop(&sandbox.id));
        client.deprovision(&sandbox.release()).unwrap();
    }
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires platform snapshot capture/restore, a shell-equipped image, and a hypervisor"]
fn platform_snapshots_restores_are_isolated_and_restart_without_tenant_state() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = Arc::new(AgentBackend::new(platform_snapshot_config(state.path())).unwrap());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let first = provision(&client, &backend);
    let second = provision(&client, &backend);
    let generation = assert_platform_clone(
        &backend,
        &client.start(&first.id).unwrap(),
        TemplateClass::NoNic,
    );
    assert_snapshot_command(
        &client,
        &first.id,
        "printf first > /tmp/platform-snapshot-marker",
        b"",
    );
    assert_platform_clone(
        &backend,
        &client.start(&second.id).unwrap(),
        TemplateClass::NoNic,
    );
    assert_snapshot_command(
        &client,
        &second.id,
        "test ! -e /tmp/platform-snapshot-marker && printf second > /tmp/platform-snapshot-marker",
        b"",
    );
    assert_snapshot_command(
        &client,
        &first.id,
        "cat /tmp/platform-snapshot-marker",
        b"first",
    );
    assert_graceful(client.stop(&first.id));
    let restored = assert_platform_clone(
        &backend,
        &client.start(&first.id).unwrap(),
        TemplateClass::NoNic,
    );
    assert_eq!(restored, generation);
    assert_snapshot_command(
        &client,
        &first.id,
        "test ! -e /tmp/platform-snapshot-marker && printf fresh",
        b"fresh",
    );
    assert_snapshot_command(
        &client,
        &second.id,
        "cat /tmp/platform-snapshot-marker",
        b"second",
    );
    for sandbox in [first, second] {
        assert_graceful(client.stop(&sandbox.id));
        client.deprovision(&sandbox.release()).unwrap();
    }
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires platform snapshot capture/restore, a shell-equipped image, and a hypervisor"]
fn platform_snapshots_restore_at_cpu_and_memory_capacity() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = Arc::new(AgentBackend::new(platform_snapshot_config(state.path())).unwrap());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let spec = SandboxSpec::new().with_vcpus(2).with_memory_mib(512);
    let sandbox = provision_spec(&client, &backend, &ProvisionRequest::new(), &spec);
    assert_platform_clone(
        &backend,
        &client.start(&sandbox.id).unwrap(),
        TemplateClass::NoNic,
    );
    assert_snapshot_command(
        &client,
        &sandbox.id,
        "grep -c '^processor' /proc/cpuinfo",
        b"2\n",
    );
    assert_snapshot_memory(&client, &sandbox.id, 512);
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires platform snapshot capture/restore, a shell-equipped image, and a hypervisor"]
fn platform_snapshots_ineligible_resources_and_network_cold_boot() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = Arc::new(AgentBackend::new(platform_snapshot_config(state.path())).unwrap());
    ready_platform_templates(&backend);
    let client = AciEdgeSandbox::from_shared(backend.clone());
    for (spec, request, reason) in [
        (
            SandboxSpec::new().with_vcpus(4),
            ProvisionRequest::new(),
            ColdReason::VcpusAboveCapacity,
        ),
        (
            SandboxSpec::new().with_memory_mib(257),
            ProvisionRequest::new(),
            ColdReason::MemoryNotWholeBlocks,
        ),
        (
            SandboxSpec::new().with_memory_mib(128),
            ProvisionRequest::new(),
            ColdReason::MemoryBelowTemplate,
        ),
        (
            SandboxSpec::new().with_memory_mib(640),
            ProvisionRequest::new(),
            ColdReason::MemoryAboveCapacity,
        ),
        (
            SandboxSpec::new().with_guest_network("10.1.0.2/24"),
            platform_snapshot_network_request(),
            ColdReason::GuestNetwork,
        ),
    ] {
        let sandbox = provision_spec(&client, &backend, &request, &spec);
        assert_platform_cold(&client.start(&sandbox.id).unwrap(), Some(reason));
        assert_prints(&client, &sandbox.id, "fallback");
        assert_graceful(client.stop(&sandbox.id));
        client.deprovision(&sandbox.release()).unwrap();
    }
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires platform snapshot capture/restore, an image larger than 1 MiB, and a hypervisor"]
fn platform_snapshots_oversized_images_cold_boot() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let config = adjusted(platform_snapshot_config(state.path()), |setup| {
        setup.platform_snapshots = Some(PlatformSnapshots::new(2, 512).with_max_image_mib(1));
    });
    let backend = Arc::new(AgentBackend::new(config).unwrap());
    ready_platform_templates(&backend);
    let image = backend
        .images()
        .unwrap()
        .into_iter()
        .find(|image| Some(image.id) == backend.image_id())
        .unwrap();
    assert!(
        image.length > 1024 * 1024,
        "the image must exceed the template's 1 MiB capacity"
    );
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    assert_platform_cold(
        &client.start(&sandbox.id).unwrap(),
        Some(ColdReason::ImageTooLong),
    );
    assert_prints(&client, &sandbox.id, "large-image");
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires platform snapshots, a shell-equipped image, and a hypervisor"]
fn platform_snapshots_guest_debug_disables_templates() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = Arc::new(
        AgentBackend::new(adjusted(platform_snapshot_config(state.path()), |setup| {
            setup.diagnostics.guest_debug = true;
        }))
        .unwrap(),
    );
    let info = backend.info().platform_snapshots.as_ref().unwrap();
    assert_eq!(
        info.disabled_reason,
        Some(DisabledReason::GuestDebug),
        "{info:?}"
    );
    assert!(info.templates.is_empty(), "{info:?}");
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    assert_platform_cold(
        &client.start(&sandbox.id).unwrap(),
        Some(ColdReason::GuestDebug),
    );
    assert_prints(&client, &sandbox.id, "debug-cold");
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    assert_no_new_openvmm(&before);
}

const SNAPSHOT_HELPER_STATE: &str = "EDGE_AGENT_TEST_SNAPSHOT_HELPER_STATE";
const SNAPSHOT_HELPER_REPORT: &str = "EDGE_AGENT_TEST_SNAPSHOT_HELPER_REPORT";

#[test]
#[ignore = "helper process for platform_snapshots_reuse_generations_across_backends_and_processes"]
fn helper_reopens_platform_snapshot_store() {
    let Some(state) = std::env::var_os(SNAPSHOT_HELPER_STATE) else {
        return;
    };
    let backend = Arc::new(AgentBackend::new(platform_snapshot_config(Path::new(&state))).unwrap());
    ready_platform_templates(&backend);
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    assert_platform_clone(
        &backend,
        &client.start(&sandbox.id).unwrap(),
        TemplateClass::NoNic,
    );
    assert_prints(&client, &sandbox.id, "child-restored");
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    std::fs::write(
        required(SNAPSHOT_HELPER_REPORT),
        serde_json::to_vec(backend.info()).unwrap(),
    )
    .unwrap();
}

#[test]
#[ignore = "requires platform snapshot capture/restore, a shell-equipped image, and a hypervisor"]
fn platform_snapshots_reuse_generations_across_backends_and_processes() {
    let directory = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let state = directory.path().join("state");
    let report = directory.path().join("helper-info.json");
    let config = platform_snapshot_config(&state);
    let backend = Arc::new(AgentBackend::new(config.clone()).unwrap());
    ready_platform_templates(&backend);
    let reopened = AgentBackend::new(config).unwrap();
    assert_eq!(
        reopened.info().platform_snapshots,
        backend.info().platform_snapshots
    );
    let mut helper = Command::new(std::env::current_exe().unwrap())
        .args([
            "helper_reopens_platform_snapshot_store",
            "--exact",
            "--ignored",
            "--test-threads=1",
        ])
        .env(SNAPSHOT_HELPER_STATE, &state)
        .env(SNAPSHOT_HELPER_REPORT, &report)
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = helper.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            helper.kill().unwrap();
            helper.wait().unwrap();
            panic!("the snapshot-store helper did not finish within 120 seconds");
        }
        thread::sleep(Duration::from_millis(20));
    };
    assert!(status.success(), "snapshot-store helper failed: {status}");
    let info: HostInfo = serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
    assert_eq!(info.platform_snapshots, backend.info().platform_snapshots);
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    assert_platform_clone(
        &backend,
        &client.start(&sandbox.id).unwrap(),
        TemplateClass::NoNic,
    );
    assert_prints(&client, &sandbox.id, "reused");
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires platform snapshot capture/restore, a shell-equipped image, and a hypervisor"]
fn platform_snapshots_changed_capacity_uses_new_templates() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let config = platform_snapshot_config(state.path());
    let original = AgentBackend::new(config.clone()).unwrap();
    let previous = ready_platform_templates(&original);
    let changed = Arc::new(
        AgentBackend::new(adjusted(config, |setup| {
            setup.platform_snapshots = Some(PlatformSnapshots::new(2, 1024));
        }))
        .unwrap(),
    );
    let current = ready_platform_templates(&changed);
    for template in &previous.templates {
        let replacement = current
            .templates
            .iter()
            .find(|other| other.class == template.class)
            .unwrap();
        assert_ne!(template.key, replacement.key);
    }
    let client = AciEdgeSandbox::from_shared(changed.clone());
    let spec = SandboxSpec::new().with_memory_mib(768);
    let sandbox = provision_spec(&client, &changed, &ProvisionRequest::new(), &spec);
    assert_platform_clone(
        &changed,
        &client.start(&sandbox.id).unwrap(),
        TemplateClass::NoNic,
    );
    assert_prints(&client, &sandbox.id, "new-capacity");
    assert_snapshot_memory(&client, &sandbox.id, 768);
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved native library and runtime files"]
fn platform_snapshots_invalid_configuration_is_rejected_before_state() {
    for (settings, memory, field) in [
        (
            serde_json::json!({"enabled": true, "maxVcpus": 3, "maxMemoryMib": 512}),
            None,
            "maxVcpus",
        ),
        (
            serde_json::json!({"enabled": true, "maxVcpus": 2, "maxMemoryMib": 300}),
            None,
            "maxMemoryMib",
        ),
        (
            serde_json::json!({"enabled": true, "maxVcpus": 2, "maxMemoryMib": 512, "maxImageMib": 0}),
            None,
            "maxImageMib",
        ),
        (
            serde_json::json!({"enabled": true, "maxMemoryMib": 512}),
            None,
            "must set maxVcpus",
        ),
        (
            serde_json::json!({"enabled": true, "maxVcpus": 2}),
            None,
            "must set maxVcpus",
        ),
        (
            serde_json::json!({"enabled": false, "maxMemoryMib": 100}),
            None,
            "maxMemoryMib",
        ),
        (
            serde_json::json!({"enabled": true, "maxVcpus": 2, "maxMemoryMib": 512}),
            Some(257),
            "defaults.resources.memoryMib",
        ),
        (
            serde_json::json!({"enabled": true, "maxVcpus": 2, "maxMemoryMib": 512}),
            Some(1024),
            "defaults.resources.memoryMib",
        ),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let state = directory.path().join("state");
        let config = adjusted(platform_snapshot_config(&state), |setup| {
            setup.platform_snapshots = Some(serde_json::from_value(settings).unwrap());
            if let Some(memory) = memory {
                setup.defaults.resources.memory_mib = Some(memory);
            }
        });
        let error = AgentBackend::new(config).unwrap_err();
        assert_eq!(error.code(), ErrorCode::MalformedRequest, "{error}");
        assert!(error.message().contains(field), "{error}");
        assert!(
            !state.exists(),
            "invalid snapshots created state at {}",
            state.display()
        );
    }
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn guest_lifecycle_stops_gracefully_and_cleans_up() {
    let state = tempfile::tempdir().unwrap();
    let backend = backend_with(state.path(), true, |_| {});
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox_id = client
        .provision(&ProvisionRequest::new())
        .unwrap()
        .sandbox_id;
    let result = (|| {
        let started = client.start(&sandbox_id)?;
        if !started
            .metadata
            .as_ref()
            .is_some_and(|metadata| metadata.contains_key("guestBuildId"))
        {
            return Err(Error::new(
                ErrorCode::BackendError,
                "the guest did not report a build ID",
            ));
        }
        let executed = client
            .exec(&sandbox_id, &ExecRequest::command_line("printf READY"))?
            .wait_with_output()?;
        if executed.outcome != ExecOutcome::Exited(0) || executed.stdout != b"READY" {
            return Err(Error::new(
                ErrorCode::BackendError,
                format!(
                    "guest exec outcome {:?}, stdout {:?}, stderr {:?}",
                    executed.outcome,
                    String::from_utf8_lossy(&executed.stdout),
                    String::from_utf8_lossy(&executed.stderr),
                ),
            ));
        }
        let logs = backend.guest_logs(&sandbox_id)?;
        if !logs.windows(5).any(|window| window == b"exec:") {
            return Err(Error::new(
                ErrorCode::BackendError,
                "guest log stream omitted the executed command",
            ));
        }
        let stopped = client.stop(&sandbox_id)?;
        if stopped
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("forced"))
            .and_then(serde_json::Value::as_bool)
            != Some(false)
        {
            return Err(Error::new(
                ErrorCode::BackendError,
                format!("guest shutdown was not graceful: {:?}", stopped.metadata),
            ));
        }
        let console = std::fs::read(backend.console_log_path(&sandbox_id)).map_err(|error| {
            Error::new(
                ErrorCode::BackendError,
                "cannot read the guest boot console",
            )
            .with_source(error)
        })?;
        if [b"NVX-EDGE-FATAL".as_slice(), b"NVX-EDGE-SHUTDOWN-ERROR"]
            .iter()
            .any(|marker| {
                console
                    .windows(marker.len())
                    .any(|window| window == *marker)
            })
        {
            return Err(Error::new(
                ErrorCode::BackendError,
                "the guest reported a fatal or shutdown error",
            ));
        }
        client.deprovision(&sandbox_id)?;
        if state.path().join(sandbox_id.token()).exists() {
            return Err(Error::new(
                ErrorCode::BackendError,
                "deprovision left sandbox state behind",
            ));
        }
        Ok::<_, aci_edge_sandboxes::Error>(())
    })();
    if let Err(error) = result {
        let log = std::fs::read_to_string(backend.log_path(&sandbox_id))
            .unwrap_or_else(|read| format!("cannot read OpenVMM diagnostic log: {read}"));
        let console = std::fs::read_to_string(backend.console_log_path(&sandbox_id))
            .unwrap_or_else(|read| format!("cannot read guest boot console: {read}"));
        let outcome = std::fs::read_to_string(backend.outcome_report_path(&sandbox_id))
            .unwrap_or_else(|read| format!("cannot read OpenVMM outcome report: {read}"));
        let stop = client.stop(&sandbox_id);
        let deprovision = client.deprovision(&sandbox_id);
        panic!(
            "guest lifecycle failed: {error}; recovery stop: {stop:?}; \
             recovery deprovision: {deprovision:?}; OpenVMM log: {log}; \
             guest console: {console}; OpenVMM outcome: {outcome}"
        );
    }
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn exec_reports_exit_codes_timeouts_and_unlimited_output() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    let id = &sandbox.id;
    client.start(id).unwrap();
    let capabilities = client.capabilities();
    assert!(capabilities.exec.stdin && capabilities.exec.cancel && capabilities.exec.concurrent);
    assert_eq!(capabilities.exec.max_output_bytes, None);

    let output = exec(
        &client,
        id,
        &ExecRequest::command_line("printf out; printf err >&2; exit 7"),
    );
    assert_eq!(output.outcome, ExecOutcome::Exited(7));
    assert_eq!(output.stdout, b"out");
    assert_eq!(output.stderr, b"err");

    let output = exec(
        &client,
        id,
        &ExecRequest::argv([
            "/bin/sh",
            "-c",
            "printf '%s|' \"$@\"",
            "sh",
            "a  b",
            "$HOME",
        ]),
    );
    assert_eq!(output.outcome, ExecOutcome::Exited(0));
    assert_eq!(output.stdout, b"a  b|$HOME|");

    let started = Instant::now();
    let output = exec(
        &client,
        id,
        &ExecRequest::command_line("sleep 30").with_timeout(Duration::from_secs(1)),
    );
    assert_eq!(output.outcome, ExecOutcome::TimedOut);
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "a one-second timeout took {:?}",
        started.elapsed()
    );

    // Output that the caller holds without reading cannot delay a timeout.
    let mut execution = client
        .exec(
            id,
            &ExecRequest::command_line("head -c 67108864 /dev/zero")
                .with_timeout(Duration::from_secs(2)),
        )
        .unwrap();
    let retained = execution.take_stdout().unwrap();
    let started = Instant::now();
    assert_eq!(execution.wait().unwrap(), ExecOutcome::TimedOut);
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "a timeout with retained output took {:?}",
        started.elapsed()
    );
    drop(retained);

    let output = exec(
        &client,
        id,
        &ExecRequest::command_line("yes | head -c 1100000"),
    );
    assert_eq!(output.outcome, ExecOutcome::Exited(0));
    assert_eq!(output.stdout.len(), 1_100_000);
    assert!(output.stdout.chunks(2).all(|pair| pair[0] == b'y'));

    for index in 0..20 {
        assert_prints(&client, id, &format!("command{index}"));
    }
    let mut execution = client
        .exec(
            id,
            &ExecRequest::command_line("cat").with_stdin(StdinMode::Piped),
        )
        .unwrap();
    let mut stdin = execution.take_stdin().unwrap();
    stdin.write_all(b"piped").unwrap();
    drop(stdin);
    let output = execution.wait_with_output().unwrap();
    assert_eq!(
        (output.outcome, output.stdout.as_slice()),
        (ExecOutcome::Exited(0), &b"piped"[..])
    );
    let logs = backend.guest_logs(id).unwrap();
    assert!(logs.windows(5).any(|window| window == b"exec:"));
    assert!(logs.windows(14).any(|window| window == b"exec-complete:"));

    assert_graceful(client.stop(id));
    client.deprovision(id).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn lifecycle_errors_follow_state_and_a_stopped_sandbox_restarts() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    let id = &sandbox.id;

    assert_eq!(
        failure(client.exec(id, &ExecRequest::command_line("true"))),
        ErrorCode::NotStarted
    );
    client.start(id).unwrap();
    assert_eq!(failure(client.start(id)), ErrorCode::AlreadyStarted);
    assert_eq!(failure(client.deprovision(id)), ErrorCode::AlreadyStarted);
    assert_prints(&client, id, "first");
    assert_graceful(client.stop(id));
    assert_eq!(failure(client.stop(id)), ErrorCode::AlreadyStopped);
    assert_eq!(
        failure(client.exec(id, &ExecRequest::command_line("true"))),
        ErrorCode::NotStarted
    );

    client.start(id).unwrap();
    assert_prints(&client, id, "second");
    assert_graceful(client.stop(id));
    client.deprovision(id).unwrap();
    assert_eq!(failure(client.start(id)), ErrorCode::StaleId);
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn new_backend_reattaches_to_a_running_guest_and_forces_a_stop() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let id = {
        let first = backend(state.path());
        let client = AciEdgeSandbox::from_shared(first.clone());
        let sandbox = provision(&client, &first);
        client.start(&sandbox.id).unwrap();
        sandbox.release()
    };

    // No graceful shutdown fits in a nanosecond, so the stop has to terminate OpenVMM.
    let second = backend_with(state.path(), false, |setup| {
        setup.timeouts.stop_ms = 1;
    });
    let client = AciEdgeSandbox::from_shared(second.clone());
    let sandbox = Cleanup {
        client: &client,
        backend: &second,
        id,
        armed: true,
    };
    assert_prints(&client, &sandbox.id, "reattached");
    let logs = second.guest_logs(&sandbox.id).unwrap();
    assert!(logs.windows(5).any(|window| window == b"exec:"));
    let stopped = client.stop(&sandbox.id).unwrap();
    assert_eq!(forced(&stopped), Some(true), "{:?}", stopped.metadata);
    // The first backend's listener still held the boot console, so the second one waited.
    assert_console_captured(&stopped);
    assert_eq!(
        failure(client.exec(&sandbox.id, &ExecRequest::command_line("true"))),
        ErrorCode::NotStarted
    );
    client.deprovision(&sandbox.id).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn a_crashed_guest_is_not_running_and_restarts_with_its_console_captured() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend_with(state.path(), true, |_| {});
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    let id = &sandbox.id;
    client.start(id).unwrap();
    assert_prints(&client, id, "before-crash");

    let launched: Vec<u32> = openvmm_processes().difference(&before).copied().collect();
    assert_eq!(launched.len(), 1, "{launched:?}");
    kill_process(launched[0]);
    assert_no_new_openvmm(&before);
    assert_eq!(
        failure(client.exec(id, &ExecRequest::command_line("true"))),
        ErrorCode::NotStarted
    );
    assert_eq!(failure(client.stop(id)), ErrorCode::AlreadyStopped);

    let console = backend.console_log_path(id);
    let crashed = std::fs::metadata(&console).unwrap().len();
    client.start(id).unwrap();
    assert_prints(&client, id, "after-crash");
    assert_graceful(client.stop(id));
    let restarted = std::fs::metadata(&console).unwrap().len();
    assert!(
        restarted > crashed,
        "the restarted guest's boot console was not captured ({crashed} -> {restarted} bytes)"
    );
    client.deprovision(id).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "helper process for guest_survives_its_caller_and_a_killed_start_leaves_no_vm"]
fn helper_starts_a_sandbox_in_another_process() {
    let Some(sandbox) = std::env::var_os(HELPER_SANDBOX) else {
        return;
    };
    let client = AciEdgeSandbox::from_shared(backend(&required(HELPER_STATE)));
    let id = SandboxId::parse(&sandbox.to_string_lossy()).unwrap();
    client.start(&id).unwrap();
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn guest_survives_its_caller_and_a_killed_start_leaves_no_vm() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend_with(state.path(), false, |setup| {
        setup.timeouts.stop_ms = 5_000;
    });
    let client = AciEdgeSandbox::from_shared(backend.clone());

    let sandbox = provision(&client, &backend);
    let status = start_in_helper(state.path(), &sandbox.id).wait().unwrap();
    assert!(
        status.success(),
        "the helper process could not start the guest: {status}"
    );
    assert_prints(&client, &sandbox.id, "survived");
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.id).unwrap();
    drop(sandbox);
    assert_no_new_openvmm(&before);

    for delay in [0, 100, 300, 700, 1500] {
        let sandbox = provision(&client, &backend);
        let mut helper = start_in_helper(state.path(), &sandbox.id);
        thread::sleep(Duration::from_millis(delay));
        let _ = helper.kill();
        let _ = helper.wait();
        match client.stop(&sandbox.id) {
            Ok(_) => {}
            Err(error) if error.code() == ErrorCode::AlreadyStopped => {}
            Err(error) => panic!("stop after a start killed at {delay} ms failed: {error}"),
        }
        client.deprovision(&sandbox.id).unwrap_or_else(|error| {
            panic!("deprovision after a start killed at {delay} ms failed: {error}")
        });
        drop(sandbox);
        assert_no_new_openvmm(&before);
    }
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn parallel_sandboxes_and_repeated_restarts_stay_isolated() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());

    thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|index| {
                let (client, backend) = (&client, &backend);
                scope.spawn(move || {
                    let sandbox = provision(client, backend);
                    client.start(&sandbox.id).unwrap();
                    assert_prints(client, &sandbox.id, &format!("sandbox{index}"));
                    assert_graceful(client.stop(&sandbox.id));
                    client.deprovision(&sandbox.id).unwrap();
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
    });
    assert_no_new_openvmm(&before);

    let sandbox = provision(&client, &backend);
    let mut starts = Vec::new();
    for cycle in 0..8 {
        let called = Instant::now();
        let started = client.start(&sandbox.id).unwrap();
        let total = called.elapsed().as_millis();
        let boot = started
            .metadata
            .as_ref()
            .and_then(|metadata| metadata.get("bootMilliseconds"))
            .and_then(serde_json::Value::as_u64)
            .unwrap();
        starts.push((total, boot));
        assert_prints(&client, &sandbox.id, &format!("cycle{cycle}"));
        assert_graceful(client.stop(&sandbox.id));
    }
    client.deprovision(&sandbox.id).unwrap();
    eprintln!("(start call, boot) milliseconds across restarts: {starts:?}");
    assert!(
        starts
            .iter()
            .all(|&(total, boot)| total.saturating_sub(u128::from(boot))
                < MAX_START_OVERHEAD.as_millis()),
        "starts spent more than {MAX_START_OVERHEAD:?} outside the guest boot: {starts:?}"
    );
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn concurrent_commands_share_one_guest() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    client.start(&sandbox.id).unwrap();

    let started = Instant::now();
    thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|index| {
                let (client, id) = (&client, &sandbox.id);
                scope.spawn(move || {
                    let output = exec(
                        client,
                        id,
                        &ExecRequest::command_line(format!("sleep 1; printf parallel{index}")),
                    );
                    assert_eq!(output.outcome, ExecOutcome::Exited(0), "{output:?}");
                    assert_eq!(
                        String::from_utf8_lossy(&output.stdout),
                        format!("parallel{index}")
                    );
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
    });
    eprintln!(
        "four concurrent one-second commands took {:?}",
        started.elapsed()
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "concurrent commands were serialized"
    );
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.id).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn exec_streams_output_and_input_while_the_workload_runs() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    let id = &sandbox.id;
    client.start(id).unwrap();

    // Output arrives while the workload runs.
    let mut execution = client
        .exec(
            id,
            &ExecRequest::command_line("printf a; sleep 2; printf b"),
        )
        .unwrap();
    let mut stdout = execution.take_stdout().unwrap();
    let mut first = [0u8; 1];
    stdout.read_exact(&mut first).unwrap();
    let first_at = Instant::now();
    let mut rest = Vec::new();
    stdout.read_to_end(&mut rest).unwrap();
    assert_eq!((&first[..], rest.as_slice()), (&b"a"[..], &b"b"[..]));
    assert!(
        first_at.elapsed() >= Duration::from_millis(1500),
        "the first output arrived only {:?} before the last",
        first_at.elapsed()
    );
    assert_eq!(execution.wait().unwrap(), ExecOutcome::Exited(0));

    // Standard input reaches the workload exactly, and its end ends the workload.
    let input: Vec<u8> = (0u32..10 << 20)
        .map(|index| (index.wrapping_mul(2_654_435_761) >> 24) as u8)
        .collect();
    let mut execution = client
        .exec(
            id,
            &ExecRequest::argv(["/bin/cat"]).with_stdin(StdinMode::Piped),
        )
        .unwrap();
    let mut stdin = execution.take_stdin().unwrap();
    let mut stdout = execution.take_stdout().unwrap();
    let sent = &input;
    let echoed = thread::scope(|scope| {
        scope.spawn(move || stdin.write_all(sent).unwrap());
        let mut echoed = Vec::new();
        stdout.read_to_end(&mut echoed).unwrap();
        echoed
    });
    assert!(
        echoed == input,
        "cat echoed {} of {} bytes",
        echoed.len(),
        input.len()
    );
    assert_eq!(execution.wait().unwrap(), ExecOutcome::Exited(0));

    // A write followed at once by the end of input delivers every byte.
    let mut execution = client
        .exec(
            id,
            &ExecRequest::command_line("wc -c").with_stdin(StdinMode::Piped),
        )
        .unwrap();
    let mut stdin = execution.take_stdin().unwrap();
    stdin.write_all(&input[..100_000]).unwrap();
    drop(stdin);
    let output = execution.wait_with_output().unwrap();
    assert_eq!(output.outcome, ExecOutcome::Exited(0));
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "100000");

    // A workload that stops reading exits cleanly while more input is pending.
    let mut execution = client
        .exec(
            id,
            &ExecRequest::command_line("head -c 1").with_stdin(StdinMode::Piped),
        )
        .unwrap();
    let mut stdin = execution.take_stdin().unwrap();
    let writer = thread::spawn(move || {
        let _ = stdin.write_all(&vec![b'x'; 8 << 20]);
    });
    let output = execution.wait_with_output().unwrap();
    assert_eq!(
        (output.outcome, output.stdout.as_slice()),
        (ExecOutcome::Exited(0), &b"x"[..])
    );
    writer.join().unwrap();

    // A dropped reader loses only its own stream: standard error keeps flowing, and the outcome
    // is the workload's own.
    let mut execution = client
        .exec(
            id,
            &ExecRequest::command_line(
                "yes out | head -c 4000000; yes err | head -c 3000000 >&2; exit 5",
            ),
        )
        .unwrap();
    let mut stdout = execution.take_stdout().unwrap();
    let mut stderr = execution.take_stderr().unwrap();
    let mut some = [0u8; 4096];
    stdout.read_exact(&mut some).unwrap();
    drop(stdout);
    let mut errors = Vec::new();
    stderr.read_to_end(&mut errors).unwrap();
    assert_eq!(errors.len(), 3_000_000);
    assert_eq!(execution.wait().unwrap(), ExecOutcome::Exited(5));

    assert_graceful(client.stop(id));
    client.deprovision(id).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn a_cancel_releases_a_blocked_stdin_writer_and_the_backend_closes() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    let id = &sandbox.id;
    client.start(id).unwrap();

    // A caller that keeps writing to a workload that never reads stalls on guest credit; a cancel
    // ends the execution and the caller's write instead of leaving it blocked.
    let mut execution = client
        .exec(
            id,
            &ExecRequest::command_line("sleep 600").with_stdin(StdinMode::Piped),
        )
        .unwrap();
    let mut stdin = execution.take_stdin().unwrap();
    let (sender, written) = std::sync::mpsc::channel();
    let writer = thread::spawn(move || {
        let chunk = [b'x'; 64 << 10];
        let ended = loop {
            if let Err(error) = stdin.write_all(&chunk) {
                break error.kind();
            }
        };
        sender.send(ended).unwrap();
    });
    thread::sleep(Duration::from_secs(2));
    assert!(
        written.try_recv().is_err(),
        "the writer ended before the cancel"
    );
    let (sender, completed) = std::sync::mpsc::channel();
    let waiter = thread::spawn(move || {
        let outcome = execution
            .canceller()
            .cancel()
            .and_then(|()| execution.wait());
        sender.send(outcome).unwrap();
    });
    assert_eq!(
        completed
            .recv_timeout(Duration::from_secs(5))
            .expect("cancellation and waiting did not finish within five seconds")
            .unwrap(),
        ExecOutcome::Cancelled
    );
    waiter.join().unwrap();
    let ended = written
        .recv_timeout(Duration::from_secs(30))
        .expect("the stdin writer never returned after the cancel");
    assert_eq!(ended, ErrorKind::BrokenPipe);
    writer.join().unwrap();

    // The sandbox keeps running workloads after the cancel.
    let output = exec(&client, id, &ExecRequest::command_line("echo after-cancel"));
    assert_eq!(
        (
            output.outcome,
            String::from_utf8_lossy(&output.stdout).trim()
        ),
        (ExecOutcome::Exited(0), "after-cancel")
    );

    // An explicit close reports the host's close status, which dropping the backend discards.
    assert_graceful(client.stop(id));
    client.deprovision(id).unwrap();
    sandbox.release();
    drop(client);
    Arc::into_inner(backend)
        .expect("the test holds the only backend")
        .close()
        .unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn cancelled_timed_out_and_finished_executions_leave_nothing_running() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    let id = &sandbox.id;
    client.start(id).unwrap();

    // Cancel kills the workload and its descendants at once.
    let mut execution = client
        .exec(
            id,
            &ExecRequest::command_line(heartbeat("/tmp/cancelled", "sleep 100")),
        )
        .unwrap();
    let mut stdout = execution.take_stdout().unwrap();
    await_ready(&mut stdout);
    let cancelled = Instant::now();
    execution.canceller().cancel().unwrap();
    drop(stdout);
    assert_eq!(execution.wait().unwrap(), ExecOutcome::Cancelled);
    assert!(
        cancelled.elapsed() < Duration::from_secs(1),
        "cancel took {:?}",
        cancelled.elapsed()
    );
    assert_stopped(&client, id, "/tmp/cancelled");

    // A cancel after the workload exited keeps its outcome.
    let execution = client
        .exec(id, &ExecRequest::command_line("exit 3"))
        .unwrap();
    let canceller = execution.canceller();
    thread::sleep(Duration::from_millis(500));
    canceller.cancel().unwrap();
    assert_eq!(execution.wait().unwrap(), ExecOutcome::Exited(3));

    // The guest times out the whole process tree, at millisecond precision.
    for (index, timeout) in [
        Duration::from_millis(1),
        Duration::from_millis(999),
        Duration::from_secs(1),
    ]
    .into_iter()
    .enumerate()
    {
        let file = format!("/tmp/timed-out-{index}");
        let started = Instant::now();
        let output = exec(
            &client,
            id,
            &ExecRequest::command_line(heartbeat(&file, "sleep 30")).with_timeout(timeout),
        );
        assert_eq!(output.outcome, ExecOutcome::TimedOut, "{timeout:?}");
        assert!(
            started.elapsed() < timeout + Duration::from_secs(5),
            "a {timeout:?} timeout took {:?}",
            started.elapsed()
        );
        assert_stopped(&client, id, &file);
    }
    let output = exec(
        &client,
        id,
        &ExecRequest::command_line("sleep 1; printf done").with_timeout(Duration::ZERO),
    );
    assert_eq!(
        (output.outcome, output.stdout.as_slice()),
        (ExecOutcome::Exited(0), &b"done"[..])
    );
    let maximum = Duration::from_millis(client.capabilities().exec.max_timeout_ms.unwrap());
    let output = exec(
        &client,
        id,
        &ExecRequest::command_line("true").with_timeout(maximum),
    );
    assert_eq!(output.outcome, ExecOutcome::Exited(0));
    let error = client
        .exec(
            id,
            &ExecRequest::command_line("true").with_timeout(maximum + Duration::from_millis(1)),
        )
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PolicyValidation, "{error}");

    // Descendants end with their execution.
    let started = Instant::now();
    let output = exec(
        &client,
        id,
        &ExecRequest::command_line(heartbeat("/tmp/descendant", "true")),
    );
    assert_eq!(
        (output.outcome, output.stdout.as_slice()),
        (ExecOutcome::Exited(0), &b"ready\n"[..])
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_stopped(&client, id, "/tmp/descendant");

    assert_graceful(client.stop(id));
    client.deprovision(id).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn executions_run_concurrently_without_stalling_each_other() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    let id = &sandbox.id;
    client.start(id).unwrap();

    let started = Instant::now();
    let executions: Vec<_> = (0..8)
        .map(|_| {
            client
                .exec(id, &ExecRequest::command_line("sleep 1"))
                .unwrap()
        })
        .collect();
    for execution in executions {
        assert_eq!(execution.wait().unwrap(), ExecOutcome::Exited(0));
    }
    let parallel = started.elapsed();
    assert!(
        parallel < Duration::from_secs(2),
        "eight concurrent one-second commands took {parallel:?}"
    );

    // A reader that never reads stalls only its own execution, and bounds the caller's memory.
    let quick = |count: usize| -> Duration {
        let samples = (0..count)
            .map(|_| {
                let started = Instant::now();
                assert_eq!(
                    run(&client, id, &["/bin/true"]).outcome,
                    ExecOutcome::Exited(0)
                );
                started.elapsed()
            })
            .collect();
        percentile(samples, 95)
    };
    let alone = quick(50);
    let resident = resident_bytes();
    let mut flood = client
        .exec(id, &ExecRequest::command_line("yes | head -c 209715200"))
        .unwrap();
    let unread = flood.take_stdout().unwrap();
    thread::sleep(Duration::from_secs(1));
    let beside = quick(50);
    let grown = resident_bytes().saturating_sub(resident);
    eprintln!(
        "/bin/true p95: {alone:?} alone, {beside:?} beside a stalled 200 MiB reader; \
         memory grew {} MiB",
        grown >> 20
    );
    // Windows timers tick every 15.6 ms and round the waits of an execution up to whole ticks, so
    // there a sample can take a tick more without anything stalling it.
    let tick = if cfg!(windows) {
        Duration::from_micros(15_625)
    } else {
        Duration::ZERO
    };
    assert!(
        beside <= alone * 2 + Duration::from_millis(2) + tick,
        "a stalled reader slowed other executions from {alone:?} to {beside:?}"
    );
    assert!(
        grown < 64 << 20,
        "a stalled reader grew memory by {grown} bytes"
    );
    flood.canceller().cancel().unwrap();
    drop(unread);
    assert_eq!(flood.wait().unwrap(), ExecOutcome::Cancelled);

    // Streams retire: a thousand short executions in a row leave none behind.
    let started = Instant::now();
    for _ in 0..1000 {
        let execution = client.exec(id, &ExecRequest::argv(["/bin/true"])).unwrap();
        assert_eq!(execution.wait().unwrap(), ExecOutcome::Exited(0));
    }
    eprintln!("1000 executions in a row took {:?}", started.elapsed());

    // Executions are bounded per sandbox, and a stop at full capacity still succeeds.
    thread::sleep(Duration::from_millis(200));
    let running: Vec<_> = (0..16)
        .map(|_| {
            client
                .exec(id, &ExecRequest::command_line("sleep 30"))
                .unwrap()
        })
        .collect();
    let refused = Instant::now();
    let error = client
        .exec(id, &ExecRequest::command_line("true"))
        .unwrap_err();
    assert!(refused.elapsed() < Duration::from_millis(100));
    assert_eq!(error.code(), ErrorCode::BackendError, "{error}");
    assert!(
        error.message().contains("too many concurrent executions"),
        "{error}"
    );
    assert_graceful(client.stop(id));
    for execution in running {
        let outcome = execution.wait().unwrap();
        assert!(
            matches!(
                outcome,
                ExecOutcome::Signaled(_) | ExecOutcome::Failed(ExecFailure::Workload)
            ),
            "{outcome:?}"
        );
    }
    client.deprovision(id).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "helper process for executions_end_with_their_caller_and_their_sandbox"]
fn helper_runs_a_command_in_another_process() {
    let Some(sandbox) = std::env::var_os(HELPER_SANDBOX) else {
        return;
    };
    let client = AciEdgeSandbox::from_shared(backend(&required(HELPER_STATE)));
    let id = SandboxId::parse(&sandbox.to_string_lossy()).unwrap();
    client.start(&id).unwrap();
    let mut execution = client
        .exec(
            &id,
            &ExecRequest::command_line(heartbeat("/tmp/orphaned", "sleep 100")),
        )
        .unwrap();
    let mut stdout = execution.take_stdout().unwrap();
    await_ready(&mut stdout);
    println!("HELPER_EXEC_RUNNING");
    std::io::stdout().flush().unwrap();
    let _ = execution.wait();
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn executions_end_with_their_caller_and_their_sandbox() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    let id = &sandbox.id;

    // A caller that dies takes its executions with it.
    let mut helper = Command::new(std::env::current_exe().unwrap())
        .args([
            "helper_runs_a_command_in_another_process",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(HELPER_STATE, state.path())
        .env(HELPER_SANDBOX, id.as_str())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = BufReader::new(helper.stdout.take().unwrap()).lines();
    let mut running = false;
    for line in lines {
        if line.unwrap().contains("HELPER_EXEC_RUNNING") {
            running = true;
            break;
        }
    }
    assert!(running, "the helper never ran its command");
    helper.kill().unwrap();
    helper.wait().unwrap();
    // The guest ends the workload once it sees the session end.
    thread::sleep(Duration::from_secs(1));
    assert_stopped(&client, id, "/tmp/orphaned");

    // A stop ends running executions as signaled, and succeeds.
    let mut execution = client
        .exec(
            id,
            &ExecRequest::command_line(heartbeat("/tmp/stopped", "sleep 100")),
        )
        .unwrap();
    let mut stdout = execution.take_stdout().unwrap();
    await_ready(&mut stdout);
    drop(stdout);
    assert_graceful(client.stop(id));
    let outcome = execution.wait().unwrap();
    assert!(matches!(outcome, ExecOutcome::Signaled(_)), "{outcome:?}");

    client.deprovision(id).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn registered_images_are_staged_and_start_without_hashing() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let image = copied_image(state.path());
    let created = Instant::now();
    let first = AgentBackend::new(native_config(state.path(), &image)).unwrap();
    let hashed = created.elapsed();
    let id = first.image_id().unwrap();
    let created = Instant::now();
    let backend = Arc::new(AgentBackend::new(native_config(state.path(), &image)).unwrap());
    let reused = created.elapsed();
    eprintln!("backend creation: {hashed:?} registering the image, {reused:?} reusing it");
    assert_eq!(backend.image_id(), Some(id));
    assert_eq!(backend.runtime_digests(), first.runtime_digests());
    let images = backend.images().unwrap();
    assert_eq!(images.len(), 1, "{images:?}");
    let staged = images[0].path.clone();
    assert_ne!(staged, image, "registration stages a copy of the image");
    let metadata = std::fs::metadata(&staged).unwrap();
    assert!(metadata.permissions().readonly(), "{}", staged.display());
    assert_eq!(
        (
            images[0].id,
            images[0].length,
            images[0].intact,
            images[0].trusted
        ),
        (id, metadata.len(), true, false)
    );
    // The ID is the SHA-256 of the registered file, whose raw disk the staged copy holds.
    assert_eq!(id, ImageId::from_sha256(sha256_of(&image)));
    assert_raw_copy(&image, &staged);

    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    let overhead = start_overhead(&client, &sandbox.id);
    eprintln!("the first start spent {overhead:?} outside the guest boot");
    assert_prints(&client, &sandbox.id, "registered");
    assert_graceful(client.stop(&sandbox.id));

    // Sandboxes boot the staged copy, so a change to the registered file does not reach them, but
    // provision refuses the file's path until it is registered again.
    touch(&image);
    client.start(&sandbox.id).unwrap();
    assert_prints(&client, &sandbox.id, "staged");
    assert_graceful(client.stop(&sandbox.id));
    let by_path = SandboxSpec::new().with_image(ImageSource::Path(image.clone()));
    assert_unavailable(
        client.provision_with(&ProvisionRequest::new(), &by_path),
        "changed since it was registered; register it again",
    );
    assert_eq!(
        backend
            .register_image(&image, ImageDigest::Compute)
            .unwrap()
            .id,
        id
    );
    let other = provision_spec(&client, &backend, &ProvisionRequest::new(), &by_path);
    client.deprovision(&other.release()).unwrap();

    // A changed staged copy fails closed, without hashing, until registering the image again
    // stages it anew.
    make_writable(&staged);
    touch(&staged);
    assert_unavailable(
        client.start(&sandbox.id),
        "changed since it was registered; register it again",
    );
    assert_unavailable(client.provision(&ProvisionRequest::new()), "changed since");
    assert!(!backend.images().unwrap()[0].intact);
    assert_eq!(
        failure(backend.unregister_image(&id)),
        ErrorCode::PolicyValidation
    );
    let registered = backend
        .register_image(&image, ImageDigest::Compute)
        .unwrap();
    assert_eq!((registered.id, registered.intact), (id, true));
    let metadata = std::fs::metadata(&registered.path).unwrap();
    assert!(metadata.permissions().readonly(), "{registered:?}");
    client.start(&sandbox.id).unwrap();
    assert_prints(&client, &sandbox.id, "reregistered");
    assert_graceful(client.stop(&sandbox.id));
    backend.verify_image(&id).unwrap();

    // Unregistering removes the staged copy and leaves the registered file.
    client.deprovision(&sandbox.release()).unwrap();
    assert!(backend.unregister_image(&id).unwrap());
    assert!(!backend.unregister_image(&id).unwrap());
    assert!(backend.images().unwrap().is_empty());
    assert!(!registered.path.exists(), "{registered:?}");
    assert_unavailable(
        client.provision(&ProvisionRequest::new()),
        "no longer registered",
    );
    assert!(image.is_file());
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn trusted_digests_and_approved_runtime_files_follow_their_contracts() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let image = copied_image(state.path());

    // A trusted digest is recorded without hashing, even one that the content does not have, and
    // start never hashes the image, so only the diagnostic `verify_image` finds the difference.
    let claimed = ImageId::from_sha256([7; 32]);
    let trusting = Arc::new(
        AgentBackend::new(adjusted(native_config(state.path(), &image), |setup| {
            setup.defaults.image_digest = ImageDigest::Trusted(*claimed.sha256());
        }))
        .unwrap(),
    );
    assert_eq!(trusting.image_id(), Some(claimed));
    assert!(trusting.images().unwrap()[0].trusted);
    assert_unavailable(
        trusting.verify_image(&claimed),
        "no longer matches its SHA-256",
    );
    let client = AciEdgeSandbox::from_shared(trusting.clone());
    let sandbox = provision(&client, &trusting);
    client.start(&sandbox.id).unwrap();
    assert_prints(&client, &sandbox.id, "trusted");
    assert_graceful(client.stop(&sandbox.id));

    // Runtime files are checked against approved digests and pinned per sandbox.
    let digests = trusting.runtime_digests();
    let approving = |digests| {
        adjusted(native_config(state.path(), &image), move |setup| {
            runtime_files(setup).approved_sha256 = Some(digests);
        })
    };
    AgentBackend::new(approving(digests)).unwrap();
    let mut unapproved = digests;
    unapproved.initrd = [0; 32];
    assert_unavailable(
        AgentBackend::new(approving(unapproved)),
        "does not match the approved SHA-256",
    );
    let initrd = state.path().join("initramfs.cpio.gz");
    let mut changed = std::fs::read(required("EDGE_AGENT_TEST_INITRD")).unwrap();
    changed.push(0);
    std::fs::write(&initrd, changed).unwrap();
    let config = adjusted(native_config(state.path(), &image), |setup| {
        runtime_files(setup).initrd = initrd;
    });
    let other = AciEdgeSandbox::from_shared(Arc::new(AgentBackend::new(config).unwrap()));
    assert_unavailable(
        other.start(&sandbox.id),
        "provisioned with different OpenVMM runtime files",
    );
    client.deprovision(&sandbox.release()).unwrap();

    // Registered by its actual digest, the image verifies, and a backend that opens next reuses
    // that registration.
    assert!(trusting.unregister_image(&claimed).unwrap());
    let actual = trusting
        .register_image(&image, ImageDigest::Compute)
        .unwrap()
        .id;
    assert_ne!(actual, claimed);
    trusting.verify_image(&actual).unwrap();
    let reopened = AgentBackend::new(native_config(state.path(), &image)).unwrap();
    assert_eq!(reopened.image_id(), Some(actual));
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn explicit_runtime_files_register_no_references() {
    let state = tempfile::tempdir().unwrap();
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    // Without the image tool of a runtime bundle, the library pulls no reference.
    assert!(!client.capabilities().spec.image_reference);
    let reference = "registry.example/image:1";
    assert_eq!(
        failure(backend.register_reference(reference, ImageDigest::Compute)),
        ErrorCode::PolicyValidation
    );
    let spec = SandboxSpec::new().with_image(ImageSource::Reference(reference.to_owned()));
    assert_eq!(
        failure(client.provision_with(&ProvisionRequest::new(), &spec)),
        ErrorCode::PolicyValidation
    );
    assert_eq!(backend.images().unwrap().len(), 1);
}

fn image_cache_config(state: &Path, capacity: Option<u64>) -> AgentConfig {
    adjusted(
        native_config(state, &required("EDGE_AGENT_TEST_IMAGE")),
        |setup| {
            setup.defaults.image = None;
            setup.images.max_cache_capacity_bytes = capacity;
        },
    )
}

fn image_cache_bundle_config(state: &Path, capacity: Option<u64>) -> AgentConfig {
    adjusted(image_cache_config(state, capacity), |setup| {
        setup.runtime = RuntimeSource::Bundle(BundleSource {
            path: std::path::absolute(required("EDGE_AGENT_TEST_BUNDLE")).unwrap(),
            manifest_sha256: digest_from("EDGE_AGENT_TEST_BUNDLE_SHA256"),
        });
    })
}

fn image_record_path(state: &Path, id: &ImageId) -> PathBuf {
    let id = id.to_string();
    state
        .join("images")
        .join(format!("{}.json", id.strip_prefix("sha256:").unwrap()))
}

fn image_record(state: &Path, id: &ImageId) -> serde_json::Value {
    let path = image_record_path(state, id);
    serde_json::from_slice(
        &std::fs::read(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display())),
    )
    .unwrap()
}

#[track_caller]
fn assert_image_record(
    state: &Path,
    image: &RegisteredImage,
    paths: &[PathBuf],
    references: &[&str],
    protected: bool,
) -> serde_json::Value {
    let record = image_record(state, &image.id);
    assert_eq!(record["format"], 2, "{record}");
    assert_eq!(record["id"], image.id.to_string(), "{record}");
    assert_eq!(
        record["stagedPath"],
        serde_json::to_value(&image.path).unwrap(),
        "{record}"
    );
    assert_eq!(record["trusted"], false, "{record}");
    if protected {
        assert_eq!(record["protected"], true, "{record}");
    } else {
        assert!(record.get("protected").is_none(), "{record}");
    }
    let recorded_paths: Vec<PathBuf> = record["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|source| {
            assert!(source["seal"].is_object(), "{source}");
            let path: PathBuf = serde_json::from_value(source["path"].clone()).unwrap();
            assert_eq!(
                source["seal"]["length"],
                std::fs::metadata(&path).unwrap().len(),
                "{source}"
            );
            path
        })
        .collect();
    let mut expected_paths: Vec<PathBuf> = paths
        .iter()
        .map(|path| std::path::absolute(path).unwrap())
        .collect();
    expected_paths.sort();
    assert_eq!(recorded_paths, expected_paths, "{record}");
    let mut references = references.to_vec();
    references.sort();
    assert_eq!(
        record["references"],
        serde_json::json!(references),
        "{record}"
    );
    let metadata = std::fs::metadata(&image.path).unwrap();
    assert_eq!(metadata.len(), image.length, "{image:?}");
    assert!(metadata.permissions().readonly(), "{image:?}");
    assert!(image.intact && !image.trusted, "{image:?}");
    assert_eq!(record["binding"]["format"], "gpt", "{record}");
    assert_eq!(
        record["binding"]["image"]["length"], image.length,
        "{record}"
    );
    assert_eq!(record["binding"]["image"]["kind"], "regular", "{record}");
    assert_eq!(
        record["binding"]["policy"]["result"], "accepted",
        "{record}"
    );
    record
}

fn image_cache_ids(backend: &AgentBackend) -> BTreeSet<ImageId> {
    backend
        .images()
        .unwrap()
        .into_iter()
        .map(|image| image.id)
        .collect()
}

fn image_cache_bytes(backend: &AgentBackend, state: &Path) -> u64 {
    backend
        .images()
        .unwrap()
        .iter()
        .filter(|image| {
            let record = image_record(state, &image.id);
            record["protected"] == true
                || !record["references"].as_array().unwrap().is_empty()
                || record["paths"].as_array().unwrap().is_empty()
        })
        .map(|image| std::fs::metadata(&image.path).unwrap().len())
        .sum()
}

#[track_caller]
fn assert_image_capacity_rejected<T>(result: Result<T>, capacity: u64) {
    match result {
        Ok(_) => panic!("the image unexpectedly fit in a cache of {capacity} bytes"),
        Err(error) => {
            assert_eq!(error.code(), ErrorCode::PolicyValidation, "{error}");
            assert!(
                error.message().contains(&format!(
                    "more than the image cache's capacity of {capacity} bytes"
                )),
                "{error}"
            );
        }
    }
}

fn wait_for_prefetched_image(backend: &AgentBackend, id: ImageId, paths: usize) -> RegisteredImage {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(image) = backend
            .images()
            .unwrap()
            .into_iter()
            .find(|image| image.id == id)
        {
            let state = &backend.config().setup.state_root;
            if image_record(state, &id)["paths"].as_array().unwrap().len() == paths {
                return image;
            }
        }
        assert!(
            Instant::now() < deadline,
            "prefetch did not register image {id}"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

const IMAGE_CACHE_REFERENCES: [&str; 2] = [
    "mcr.microsoft.com/azurelinux/base/core:3.0",
    "mcr.microsoft.com/cbl-mariner/base/core:2.0",
];

fn register_cache_references(backend: &AgentBackend) -> [RegisteredImage; 2] {
    IMAGE_CACHE_REFERENCES.map(|reference| {
        let image = backend
            .register_reference(reference, ImageDigest::Compute)
            .unwrap();
        eprintln!("{reference}: {} staged bytes, {}", image.length, image.id);
        image
    })
}

// Restore the original VHD footer, if present, so a caller-owned alias has the reference's ID.
fn copy_registered_image(state: &Path, image: &RegisteredImage, path: &Path) -> PathBuf {
    let record = image_record(state, &image.id);
    let mut source = std::fs::File::open(&image.path).unwrap();
    let mut copy = std::fs::File::create(path).unwrap();
    std::io::copy(&mut source, &mut copy).unwrap();
    if let Some(footer) = record.get("footer") {
        let footer: Vec<u8> = serde_json::from_value(footer.clone()).unwrap();
        copy.write_all(&footer).unwrap();
    }
    drop(copy);
    assert_eq!(sha256_of(path), *image.id.sha256());
    path.to_path_buf()
}

#[test]
#[ignore = "requires an approved native library and runtime files"]
fn image_cache_capacity_zero_is_rejected_before_creating_state() {
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("state");
    let error = AgentBackend::new(image_cache_config(&state, Some(0))).unwrap_err();
    assert_eq!(error.code(), ErrorCode::MalformedRequest, "{error}");
    assert!(
        error.message().contains("images.maxCacheCapacityBytes"),
        "{error}"
    );
    assert!(!state.exists());
}

#[test]
#[ignore = "requires an approved native library, guest image, and a hypervisor"]
fn image_cache_capacity_ordinary_paths_are_external() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let path = std::path::absolute(required("EDGE_AGENT_TEST_IMAGE")).unwrap();
    let backend = Arc::new(AgentBackend::new(image_cache_config(state.path(), Some(1))).unwrap());
    let image = backend.register_image(&path, ImageDigest::Compute).unwrap();
    assert!(image.length > 1);
    assert_eq!(image.id, ImageId::from_sha256(sha256_of(&path)));
    let record = assert_image_record(state.path(), &image, &[path.clone()], &[], false);
    assert_eq!(image_cache_bytes(&backend, state.path()), 0);

    let client = AciEdgeSandbox::from_shared(backend.clone());
    for source in [
        ImageSource::Path(path.clone()),
        ImageSource::Digest(image.id),
    ] {
        let spec = SandboxSpec::new().with_image(source);
        let sandbox = provision_spec(&client, &backend, &ProvisionRequest::new(), &spec);
        client.start(&sandbox.id).unwrap();
        assert_prints(&client, &sandbox.id, "external");
        assert_graceful(client.stop(&sandbox.id));
        client.deprovision(&sandbox.release()).unwrap();
    }
    let config = adjusted(image_cache_config(state.path(), Some(1)), |setup| {
        setup.defaults.image = Some(ImageSource::Path(path.clone()));
    });
    assert_image_capacity_rejected(AgentBackend::new(config), 1);
    assert_eq!(image_record(state.path(), &image.id), record);
    assert_eq!(image_cache_ids(&backend), BTreeSet::from([image.id]));
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved native library, guest image, and a hypervisor"]
fn image_cache_capacity_default_paths_and_digests_are_protected() {
    let before = openvmm_processes();
    let path = std::path::absolute(required("EDGE_AGENT_TEST_IMAGE")).unwrap();
    for by_digest in [false, true] {
        let state = tempfile::tempdir().unwrap();
        let seed = AgentBackend::new(image_cache_config(state.path(), None)).unwrap();
        let image = seed.register_image(&path, ImageDigest::Compute).unwrap();
        let source = if by_digest {
            ImageSource::Digest(image.id)
        } else {
            ImageSource::Path(path.clone())
        };
        let mut config = image_cache_config(state.path(), None);
        config.setup.defaults.image = Some(source);
        let unlimited = AgentBackend::new(config.clone()).unwrap();
        assert_eq!(unlimited.image_id(), Some(image.id));
        let record = assert_image_record(state.path(), &image, &[path.clone()], &[], false);
        config.setup.images.max_cache_capacity_bytes = Some(image.length - 1);
        assert_image_capacity_rejected(AgentBackend::new(config.clone()), image.length - 1);
        assert_eq!(image_record(state.path(), &image.id), record);

        config.setup.images.max_cache_capacity_bytes = Some(image.length);
        let backend = Arc::new(AgentBackend::new(config.clone()).unwrap());
        assert_eq!(backend.image_id(), Some(image.id));
        assert_image_record(state.path(), &image, &[path.clone()], &[], true);
        assert_eq!(image_cache_bytes(&backend, state.path()), image.length);
        assert_eq!(
            AgentBackend::new(config).unwrap().image_id(),
            Some(image.id)
        );
        let client = AciEdgeSandbox::from_shared(backend.clone());
        let sandbox = provision(&client, &backend);
        client.start(&sandbox.id).unwrap();
        assert_prints(&client, &sandbox.id, "default");
        assert_graceful(client.stop(&sandbox.id));
        client.deprovision(&sandbox.release()).unwrap();

        assert_image_record(state.path(), &image, &[path.clone()], &[], true);
        assert!(backend.unregister_image(&image.id).unwrap());
        assert!(!image_record_path(state.path(), &image.id).exists());
        let ordinary = seed.register_image(&path, ImageDigest::Compute).unwrap();
        assert_eq!(ordinary.id, image.id);
        assert_image_record(state.path(), &ordinary, &[path.clone()], &[], false);
        assert_eq!(image_cache_bytes(&seed, state.path()), 0);
    }
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved native library, runtime files, and a guest image"]
fn image_cache_capacity_prefetch_only_registers_paths_and_deduplicates_content() {
    let directory = tempfile::tempdir().unwrap();
    let path = std::path::absolute(required("EDGE_AGENT_TEST_IMAGE")).unwrap();
    let alias = directory.path().join("alias.img");
    std::fs::copy(&path, &alias).unwrap();
    let id = ImageId::from_sha256(sha256_of(&path));
    let measured = AgentBackend::new(image_cache_config(&directory.path().join("measure"), None))
        .unwrap()
        .register_image(&path, ImageDigest::Compute)
        .unwrap();
    for capacity in [None, Some(measured.length)] {
        let state = tempfile::tempdir().unwrap();
        let mut config = image_cache_config(state.path(), capacity);
        config.setup.images.prefetch = vec![
            ImageSource::Reference(IMAGE_CACHE_REFERENCES[0].to_owned()),
            ImageSource::Digest(ImageId::from_sha256([77; 32])),
            ImageSource::Path(path.clone()),
            ImageSource::Path(alias.clone()),
        ];
        let backend = AgentBackend::new(config).unwrap();
        let image = wait_for_prefetched_image(&backend, id, 2);
        assert_image_record(
            state.path(),
            &image,
            &[path.clone(), alias.clone()],
            &[],
            capacity.is_some(),
        );
        assert_eq!(image_cache_ids(&backend), BTreeSet::from([id]));
        assert_eq!(
            image_cache_bytes(&backend, state.path()),
            if capacity.is_some() { image.length } else { 0 }
        );
    }
}

#[test]
#[ignore = "requires an approved native library, runtime bundle, public registries, and a hypervisor"]
fn image_cache_capacity_references_fit_reuse_reject_and_evict() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let unlimited = AgentBackend::new(image_cache_bundle_config(state.path(), None)).unwrap();
    let images = register_cache_references(&unlimited);
    for (image, reference) in images.iter().zip(IMAGE_CACHE_REFERENCES) {
        assert_image_record(state.path(), image, &[], &[reference], false);
    }
    let total: u64 = images.iter().map(|image| image.length).sum();
    assert_eq!(image_cache_bytes(&unlimited, state.path()), total);
    let (small, small_reference, large, large_reference) = if images[0].length <= images[1].length {
        (
            &images[0],
            IMAGE_CACHE_REFERENCES[0],
            &images[1],
            IMAGE_CACHE_REFERENCES[1],
        )
    } else {
        (
            &images[1],
            IMAGE_CACHE_REFERENCES[1],
            &images[0],
            IMAGE_CACHE_REFERENCES[0],
        )
    };
    assert!(unlimited.unregister_image(&small.id).unwrap());
    let exact = AgentBackend::new(image_cache_bundle_config(state.path(), Some(total))).unwrap();
    let fitted = exact
        .register_reference(small_reference, ImageDigest::Compute)
        .unwrap();
    assert_eq!(fitted.length, small.length);
    let record = assert_image_record(state.path(), &fitted, &[], &[small_reference], false);
    let modified = std::fs::metadata(&fitted.path).unwrap().modified().unwrap();
    assert_eq!(
        exact
            .register_reference(small_reference, ImageDigest::Compute)
            .unwrap(),
        fitted
    );
    assert_eq!(
        std::fs::metadata(&fitted.path).unwrap().modified().unwrap(),
        modified
    );
    assert_eq!(image_record(state.path(), &fitted.id), record);
    assert_eq!(image_cache_bytes(&exact, state.path()), total);
    assert!(exact.unregister_image(&fitted.id).unwrap());

    let tight = AgentBackend::new(image_cache_bundle_config(
        state.path(),
        Some(small.length - 1),
    ))
    .unwrap();
    let retained = image_record(state.path(), &large.id);
    assert_image_capacity_rejected(
        tight.register_reference(small_reference, ImageDigest::Compute),
        small.length - 1,
    );
    assert_eq!(image_cache_ids(&tight), BTreeSet::from([large.id]));
    assert_eq!(image_record(state.path(), &large.id), retained);
    let backend = Arc::new(
        AgentBackend::new(image_cache_bundle_config(state.path(), Some(small.length))).unwrap(),
    );
    let admitted = backend
        .register_reference(small_reference, ImageDigest::Compute)
        .unwrap();
    assert_eq!(admitted.length, small.length);
    assert_eq!(image_cache_ids(&backend), BTreeSet::from([admitted.id]));
    assert_eq!(image_cache_bytes(&backend, state.path()), small.length);
    assert!(!large.path.exists());
    assert!(!image_record_path(state.path(), &large.id).exists());
    assert_image_record(state.path(), &admitted, &[], &[small_reference], false);
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let old = SandboxSpec::new().with_image(ImageSource::Reference(large_reference.to_owned()));
    assert_unavailable(
        client.provision_with(&ProvisionRequest::new(), &old),
        "is not registered; register it first",
    );
    let spec = SandboxSpec::new().with_image(ImageSource::Reference(small_reference.to_owned()));
    let sandbox = provision_spec(&client, &backend, &ProvisionRequest::new(), &spec);
    client.start(&sandbox.id).unwrap();
    assert_prints(&client, &sandbox.id, "admitted");
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved native library and runtime bundle with public registry access"]
fn image_cache_capacity_reference_defaults_and_path_aliases_keep_their_attributes() {
    let state = tempfile::tempdir().unwrap();
    let unlimited = AgentBackend::new(image_cache_bundle_config(state.path(), None)).unwrap();
    let images = register_cache_references(&unlimited);
    let total: u64 = images.iter().map(|image| image.length).sum();
    let alias = copy_registered_image(state.path(), &images[0], &state.path().join("alias.vhd"));
    let mixed = unlimited
        .register_image(&alias, ImageDigest::Compute)
        .unwrap();
    assert_eq!(mixed.id, images[0].id);
    assert_image_record(
        state.path(),
        &mixed,
        &[alias.clone()],
        &[IMAGE_CACHE_REFERENCES[0]],
        false,
    );
    for (source, image, paths, reference) in [
        (
            ImageSource::Reference(IMAGE_CACHE_REFERENCES[0].to_owned()),
            &images[0],
            vec![alias.clone()],
            IMAGE_CACHE_REFERENCES[0],
        ),
        (
            ImageSource::Digest(images[1].id),
            &images[1],
            vec![],
            IMAGE_CACHE_REFERENCES[1],
        ),
    ] {
        let mut config = image_cache_bundle_config(state.path(), Some(total));
        config.setup.defaults.image = Some(source);
        let backend = AgentBackend::new(config).unwrap();
        assert_eq!(backend.image_id(), Some(image.id));
        assert_image_record(state.path(), image, &paths, &[reference], true);
    }
    assert_eq!(image_cache_bytes(&unlimited, state.path()), total);
    let raw = state.path().join("ordinary.img");
    std::fs::copy(&images[0].path, &raw).unwrap();
    let ordinary = unlimited
        .register_image(&raw, ImageDigest::Compute)
        .unwrap();
    assert_ne!(
        ordinary.id, images[0].id,
        "the reference image must retain its VHD footer"
    );
    let unchanged = assert_image_record(state.path(), &ordinary, &[raw.clone()], &[], false);
    let mut config = image_cache_bundle_config(state.path(), Some(total));
    config.setup.defaults.image = Some(ImageSource::Path(raw));
    assert_unavailable(
        AgentBackend::new(config),
        "only 0 bytes are unused and evictable",
    );
    assert_eq!(image_record(state.path(), &ordinary.id), unchanged);
    assert_eq!(image_cache_ids(&unlimited).len(), 3);
    assert_eq!(image_cache_bytes(&unlimited, state.path()), total);
}

#[test]
#[ignore = "requires an approved native library, runtime bundle, and public registry access"]
fn image_cache_capacity_default_and_prefetched_paths_share_the_limit() {
    let directory = tempfile::tempdir().unwrap();
    let seed_state = directory.path().join("seed");
    let seed = AgentBackend::new(image_cache_bundle_config(&seed_state, None)).unwrap();
    let images = register_cache_references(&seed);
    let paths = [
        copy_registered_image(
            &seed_state,
            &images[0],
            &directory.path().join("default.vhd"),
        ),
        copy_registered_image(
            &seed_state,
            &images[1],
            &directory.path().join("prefetch.vhd"),
        ),
    ];
    let total: u64 = images.iter().map(|image| image.length).sum();
    let state = directory.path().join("limited");
    let mut config = image_cache_config(&state, Some(total));
    config.setup.defaults.image = Some(ImageSource::Path(paths[0].clone()));
    config.setup.images.prefetch = vec![ImageSource::Path(paths[1].clone())];
    let backend = AgentBackend::new(config).unwrap();
    assert_eq!(backend.image_id(), Some(images[0].id));
    let prefetched = wait_for_prefetched_image(&backend, images[1].id, 1);
    let default = backend
        .images()
        .unwrap()
        .into_iter()
        .find(|image| image.id == images[0].id)
        .unwrap();
    assert_image_record(&state, &default, &[paths[0].clone()], &[], true);
    assert_image_record(&state, &prefetched, &[paths[1].clone()], &[], true);
    assert_eq!(image_cache_bytes(&backend, &state), total);

    let ordinary = directory.path().join("ordinary.img");
    std::fs::copy(&images[0].path, &ordinary).unwrap();
    let external = backend
        .register_image(&ordinary, ImageDigest::Compute)
        .unwrap();
    let record = assert_image_record(&state, &external, &[ordinary.clone()], &[], false);
    assert_eq!(image_cache_bytes(&backend, &state), total);
    let mut crowded = image_cache_config(&state, Some(total));
    crowded.setup.defaults.image = Some(ImageSource::Path(ordinary));
    assert_unavailable(
        AgentBackend::new(crowded),
        "only 0 bytes are unused and evictable",
    );
    assert_eq!(image_record(&state, &external.id), record);
    assert_eq!(image_cache_ids(&backend).len(), 3);
}

#[test]
#[ignore = "requires an approved native library, runtime bundle, public registries, and a hypervisor"]
fn image_cache_capacity_failed_prefetch_preserves_external_registration() {
    let directory = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let seed_state = directory.path().join("seed");
    let seed = AgentBackend::new(image_cache_bundle_config(&seed_state, None)).unwrap();
    let images = register_cache_references(&seed);
    let paths = [
        copy_registered_image(
            &seed_state,
            &images[0],
            &directory.path().join("default.vhd"),
        ),
        copy_registered_image(
            &seed_state,
            &images[1],
            &directory.path().join("prefetch.vhd"),
        ),
    ];
    let alias = directory.path().join("default-alias.vhd");
    std::fs::copy(&paths[0], &alias).unwrap();
    let state = directory.path().join("limited");
    let external = AgentBackend::new(image_cache_config(&state, None)).unwrap();
    let prefetched = external
        .register_image(&paths[1], ImageDigest::Compute)
        .unwrap();
    let unchanged = assert_image_record(&state, &prefetched, &[paths[1].clone()], &[], false);
    let capacity = images[0].length.max(images[1].length);
    let mut config = image_cache_config(&state, Some(capacity));
    config.setup.defaults.image = Some(ImageSource::Path(paths[0].clone()));
    config.setup.images.prefetch = vec![
        ImageSource::Path(paths[1].clone()),
        ImageSource::Path(alias.clone()),
    ];
    let backend = Arc::new(AgentBackend::new(config).unwrap());
    // The final alias confirms that the preceding prefetch attempt has finished.
    let default = wait_for_prefetched_image(&backend, images[0].id, 2);
    assert_image_record(&state, &default, &[paths[0].clone(), alias], &[], true);
    assert_eq!(image_record(&state, &prefetched.id), unchanged);
    assert_eq!(image_cache_bytes(&backend, &state), default.length);
    assert_eq!(
        image_cache_ids(&backend),
        BTreeSet::from([default.id, prefetched.id])
    );
    assert_unavailable(
        backend.register_image(&paths[1], ImageDigest::Compute),
        "only 0 bytes are unused and evictable",
    );
    assert_eq!(image_record(&state, &prefetched.id), unchanged);
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = provision(&client, &backend);
    client.start(&sandbox.id).unwrap();
    assert_prints(&client, &sandbox.id, "default-first");
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();

    assert!(backend.unregister_image(&default.id).unwrap());
    let admitted = backend
        .register_image(&paths[1], ImageDigest::Compute)
        .unwrap();
    assert_eq!(admitted.id, prefetched.id);
    assert_image_record(&state, &admitted, &[paths[1].clone()], &[], true);
    assert_eq!(image_cache_bytes(&backend, &state), admitted.length);
    assert!(admitted.length <= capacity);
    assert!(!image_record_path(&state, &default.id).exists());
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved native library, runtime bundle, public registries, and a hypervisor"]
fn image_cache_capacity_provisioned_references_are_not_evicted() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let unlimited = AgentBackend::new(image_cache_bundle_config(state.path(), None)).unwrap();
    let images = register_cache_references(&unlimited);
    assert_ne!(images[0].id, images[1].id);
    assert!(unlimited.unregister_image(&images[1].id).unwrap());
    let capacity = images[0].length.max(images[1].length);
    let backend = Arc::new(
        AgentBackend::new(image_cache_bundle_config(state.path(), Some(capacity))).unwrap(),
    );
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let spec =
        SandboxSpec::new().with_image(ImageSource::Reference(IMAGE_CACHE_REFERENCES[0].to_owned()));
    let sandbox = provision_spec(&client, &backend, &ProvisionRequest::new(), &spec);
    let record = assert_image_record(
        state.path(),
        &images[0],
        &[],
        &[IMAGE_CACHE_REFERENCES[0]],
        false,
    );
    for phase in ["provisioned", "running", "stopped"] {
        match phase {
            "running" => {
                client.start(&sandbox.id).unwrap();
                assert_prints(&client, &sandbox.id, "in-use");
            }
            "stopped" => assert_graceful(client.stop(&sandbox.id)),
            _ => {}
        }
        assert_unavailable(
            backend.register_reference(IMAGE_CACHE_REFERENCES[1], ImageDigest::Compute),
            "only 0 bytes are unused and evictable",
        );
        assert_eq!(
            image_cache_ids(&backend),
            BTreeSet::from([images[0].id]),
            "{phase}"
        );
        assert_eq!(image_record(state.path(), &images[0].id), record, "{phase}");
    }
    client.deprovision(&sandbox.release()).unwrap();
    let admitted = backend
        .register_reference(IMAGE_CACHE_REFERENCES[1], ImageDigest::Compute)
        .unwrap();
    assert_eq!(admitted.length, images[1].length);
    assert_eq!(image_cache_ids(&backend), BTreeSet::from([admitted.id]));
    assert!(!image_record_path(state.path(), &images[0].id).exists());
    assert!(!images[0].path.exists());
    assert_image_record(
        state.path(),
        &admitted,
        &[],
        &[IMAGE_CACHE_REFERENCES[1]],
        false,
    );
    assert!(image_cache_bytes(&backend, state.path()) <= capacity);
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, a runtime bundle, a registry, and a hypervisor host"]
fn registered_references_are_pulled_once_and_staged() {
    let Ok(reference) = std::env::var("EDGE_AGENT_TEST_IMAGE_REF") else {
        eprintln!("EDGE_AGENT_TEST_IMAGE_REF names no reference, so this test checked nothing");
        return;
    };
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let config = adjusted(
        native_config(state.path(), &required("EDGE_AGENT_TEST_IMAGE")),
        |setup| {
            setup.runtime = RuntimeSource::Bundle(BundleSource {
                path: std::path::absolute(required("EDGE_AGENT_TEST_BUNDLE")).unwrap(),
                manifest_sha256: digest_from("EDGE_AGENT_TEST_BUNDLE_SHA256"),
            });
        },
    );
    let backend = Arc::new(AgentBackend::new(config).unwrap());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    assert!(client.capabilities().spec.image_reference);

    // Provision takes a reference only once it is registered, which pulls and stages it.
    let spec = SandboxSpec::new().with_image(ImageSource::Reference(reference.clone()));
    assert_unavailable(
        client.provision_with(&ProvisionRequest::new(), &spec),
        "register it first",
    );
    let pulled = Instant::now();
    let registered = backend
        .register_reference(&reference, ImageDigest::Compute)
        .unwrap();
    eprintln!("registering {reference} took {:?}", pulled.elapsed());
    assert!(registered.intact && !registered.trusted, "{registered:?}");
    let staged = std::fs::metadata(&registered.path).unwrap();
    assert!(staged.permissions().readonly(), "{registered:?}");
    assert_eq!(registered.length, staged.len());

    // Registering it again reuses the registration, without pulling or staging it again.
    let reused = backend
        .register_reference(&reference, ImageDigest::Compute)
        .unwrap();
    assert_eq!(reused, registered);
    let restaged = std::fs::metadata(&registered.path).unwrap();
    assert_eq!(restaged.modified().unwrap(), staged.modified().unwrap());

    // Sandboxes boot it by its reference and by its ID.
    let sandbox = provision_spec(&client, &backend, &ProvisionRequest::new(), &spec);
    client.start(&sandbox.id).unwrap();
    assert_prints(&client, &sandbox.id, "pulled");
    assert_graceful(client.stop(&sandbox.id));
    let by_id = SandboxSpec::new().with_image(ImageSource::Digest(registered.id));
    let other = provision_spec(&client, &backend, &ProvisionRequest::new(), &by_id);
    client.deprovision(&other.release()).unwrap();

    // Unregistering removes the staged copy, and the reference must be registered again.
    client.deprovision(&sandbox.release()).unwrap();
    assert!(backend.unregister_image(&registered.id).unwrap());
    assert!(!registered.path.exists(), "{registered:?}");
    assert_unavailable(
        client.provision_with(&ProvisionRequest::new(), &spec),
        "register it first",
    );
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn host_paths_follow_the_filesystem_policy() {
    let state = tempfile::tempdir().unwrap();
    let host = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let work = host.path().join("work");
    for directory in ["src/secret", "out/frozen", "other"] {
        std::fs::create_dir_all(work.join(directory)).unwrap();
    }
    for (file, content) in [
        ("src/a.txt", "source"),
        ("src/secret/key", "hidden"),
        ("config.json", "{}"),
        ("other/c.txt", "other"),
    ] {
        std::fs::write(work.join(file), content).unwrap();
    }
    let (src, out, frozen, config) = (
        work.join("src"),
        work.join("out"),
        work.join("out").join("frozen"),
        work.join("config.json"),
    );
    let request = ProvisionRequest::new().with_filesystem(FilesystemPolicy {
        // A read-only file inside the read-only src, which OpenVMM exports read-write for out.
        readonly_paths: vec![src.clone(), config.clone(), src.join("a.txt")],
        readwrite_paths: vec![out.clone()],
        denied_paths: vec![src.join("secret")],
    });
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    // A read-only directory inside the read-write out, which only the guest could keep
    // read-only, is refused.
    let nested = ProvisionRequest::new().with_filesystem(FilesystemPolicy {
        readonly_paths: vec![frozen.clone()],
        readwrite_paths: vec![out.clone()],
        ..FilesystemPolicy::default()
    });
    assert_eq!(
        failure(client.provision(&nested)),
        ErrorCode::PolicyValidation
    );
    // Workloads never see the sandbox state, which holds the plan of every sandbox: a mapping
    // inside the state root fails, and one that contains it needs a denied path that hides it.
    let exposing = |path: &Path, denied: Vec<PathBuf>| {
        ProvisionRequest::new().with_filesystem(FilesystemPolicy {
            readonly_paths: vec![path.to_path_buf()],
            denied_paths: denied,
            ..FilesystemPolicy::default()
        })
    };
    let parent = state.path().parent().unwrap();
    for request in [
        exposing(state.path(), Vec::new()),
        exposing(parent, Vec::new()),
    ] {
        assert_eq!(
            failure(client.provision(&request)),
            ErrorCode::PolicyValidation
        );
    }
    let hidden = client
        .provision(&exposing(parent, vec![state.path().to_path_buf()]))
        .unwrap();
    client.deprovision(&hidden.sandbox_id).unwrap();

    let sandbox = started(&client, &backend, &request);
    let id = &sandbox.id;
    let (guest_src, guest_out, guest_config) = (guest(&src), guest(&out), guest(&config));

    let read = run(
        &client,
        id,
        &["/bin/cat", &format!("{guest_src}/a.txt"), &guest_config],
    );
    assert_eq!(read.stdout, b"source{}", "{read:?}");
    let listing = run(&client, id, &["/bin/ls", "-a", &guest_src]);
    assert_eq!(listing.stdout, b".\n..\na.txt\n", "{listing:?}");
    let attempts: [[&str; 2]; 5] = [
        ["/bin/cat", &format!("{guest_src}/secret/key")],
        ["/bin/touch", &format!("{guest_src}/new")],
        ["/bin/touch", &guest_config],
        ["/bin/ls", "/run/nvx/hostfs"],
        ["/bin/ls", &guest(&work.join("other"))],
    ];
    for denied in attempts {
        let output = run(&client, id, &denied);
        assert_ne!(
            output.outcome,
            ExecOutcome::Exited(0),
            "{denied:?}: {output:?}"
        );
    }
    let written = run(
        &client,
        id,
        &[
            "/bin/sh",
            "-c",
            "echo written > \"$1\"",
            "sh",
            &format!("{guest_out}/result"),
        ],
    );
    assert_eq!(written.outcome, ExecOutcome::Exited(0), "{written:?}");
    assert_eq!(
        std::fs::read_to_string(out.join("result")).unwrap(),
        "written\n"
    );
    assert_graceful(client.stop(id));
    client.deprovision(&sandbox.release()).unwrap();
    assert!(!src.join("new").exists());
    assert_no_new_openvmm(&before);
}

/// Reports what the guest reaches through aliases of the denied paths `secret` and `secret.txt`
/// in the read-write mapping `root`: each entry is `ok`, `ok:` and what was read or listed, or
/// the name of the error.
const ALIAS_PROBE: &str = r#"
import errno, json, os, sys
root = sys.argv[1]
def attempt(action):
    try:
        result = action()
    except OSError as error:
        return errno.errorcode.get(error.errno, str(error.errno))
    return "ok" if result is None else "ok:" + result
def read(path):
    with open(path) as file:
        return file.read()
def listing(path):
    return ",".join(sorted(os.listdir(path)))
def at(*parts):
    return os.path.join(root, *parts)
report = {
    "listing": attempt(lambda: listing(root)),
    "dot-dot": attempt(lambda: read(at("sub", "..", "secret", "token"))),
    "dot-dot listing": attempt(lambda: listing(at("sub", ".."))),
    "above the mapping": attempt(
        lambda: read(os.path.join(root, "..", os.path.basename(root), "secret.txt"))),
    "host link": attempt(lambda: read(at("links", "allowed"))),
    "host link into denied directory": attempt(lambda: read(at("links", "token"))),
    "host link to denied file": attempt(lambda: read(at("links", "file"))),
    "host link to denied directory": attempt(lambda: listing(at("links", "secret"))),
    "host absolute link": attempt(lambda: read(at("links", "absolute"))),
    "host hard link": attempt(lambda: read(at("hard", "secret.txt"))),
    "allowed file beside hard link": attempt(lambda: read(at("hard", "allowed.txt"))),
    "host hard link listing": attempt(lambda: listing(at("hard"))),
    "host hard link into denied directory": attempt(lambda: read(at("links", "hard-token"))),
}
if os.path.lexists(at("links", "junction")):
    report["host junction"] = attempt(lambda: listing(at("links", "junction")))
# Links that the guest creates are stored as links, which the host never follows.
os.symlink("secret/token", at("guest-link"))
os.symlink(at("secret"), at("guest-directory-link"))
report["guest link"] = attempt(lambda: read(at("guest-link")))
report["guest directory link"] = attempt(lambda: listing(at("guest-directory-link")))
report["guest hard link"] = attempt(lambda: os.link(at("secret.txt"), at("guest-hard-link")))
with open(at("decoy"), "w") as file:
    file.write("decoy")
report["rename over"] = attempt(lambda: os.rename(at("decoy"), at("secret.txt")))
report["rename away"] = attempt(lambda: os.rename(at("secret.txt"), at("moved")))
report["unlink"] = attempt(lambda: os.unlink(at("secret.txt")))
report["create inside"] = attempt(lambda: os.mkdir(at("secret", "new")))
report["link at the name"] = attempt(lambda: os.symlink("allowed.txt", at("secret.txt")))
print(json.dumps(report))
"#;

/// Creates the host symbolic link `link` to `target`, which needs Developer Mode or the
/// symbolic-link privilege on Windows.
fn host_link(target: &Path, link: &Path, directory: bool) {
    #[cfg(unix)]
    let created = {
        let _ = directory;
        std::os::unix::fs::symlink(target, link)
    };
    #[cfg(windows)]
    let created = if directory {
        std::os::windows::fs::symlink_dir(target, link)
    } else {
        std::os::windows::fs::symlink_file(target, link)
    };
    created.unwrap_or_else(|error| {
        panic!(
            "cannot link {} to {}; Windows needs Developer Mode or the symbolic-link privilege: \
             {error}",
            link.display(),
            target.display()
        )
    });
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn denied_paths_stay_hidden_through_aliases() {
    let state = tempfile::tempdir().unwrap();
    let host = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let root = host.path().join("shared");
    for directory in ["secret", "sub", "links", "hard"] {
        std::fs::create_dir_all(root.join(directory)).unwrap();
    }
    for (file, content) in [
        ("allowed.txt", "allowed"),
        ("hard/allowed.txt", "allowed"),
        ("secret/token", "token"),
        ("secret.txt", "secret"),
    ] {
        std::fs::write(root.join(file), content).unwrap();
    }
    std::fs::hard_link(
        root.join("secret.txt"),
        root.join("hard").join("secret.txt"),
    )
    .unwrap();
    let (links, up) = (root.join("links"), Path::new(".."));
    std::fs::hard_link(root.join("secret").join("token"), links.join("hard-token")).unwrap();
    host_link(&up.join("allowed.txt"), &links.join("allowed"), false);
    host_link(
        &up.join("secret").join("token"),
        &links.join("token"),
        false,
    );
    host_link(&up.join("secret.txt"), &links.join("file"), false);
    host_link(&up.join("secret"), &links.join("secret"), true);
    // Linux maps a path unchanged, so this link names the denied file's guest path too, once
    // the link targets the canonical path that the mapping uses.
    let absolute = root.join("secret").join("token");
    let absolute = if cfg!(unix) {
        std::fs::canonicalize(&absolute).unwrap()
    } else {
        absolute
    };
    host_link(&absolute, &links.join("absolute"), false);
    #[cfg(windows)]
    {
        let created = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(links.join("junction"))
            .arg(root.join("secret"))
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(created.success(), "mklink /J failed: {created}");
    }
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = started(
        &client,
        &backend,
        &ProvisionRequest::new().with_filesystem(FilesystemPolicy {
            readwrite_paths: vec![root.clone()],
            denied_paths: vec![root.join("secret"), root.join("secret.txt")],
            ..FilesystemPolicy::default()
        }),
    );
    let printed = python(&client, &sandbox.id, ALIAS_PROBE, &[&guest(&root)]);
    // The guest resolves every link itself, and OpenVMM refuses each lookup of a denied path,
    // and of another name for a denied object. OpenVMM never reads the target of an absolute
    // Windows link or junction for the guest. It knows only the denied objects themselves, so a
    // host hard link to a file inside a denied directory stays readable.
    let absolute = if cfg!(windows) { "EPERM" } else { "EACCES" };
    let mut expected = serde_json::json!({
        "listing": "ok:allowed.txt,hard,links,sub",
        "dot-dot": "EACCES",
        "dot-dot listing": "ok:allowed.txt,hard,links,sub",
        "above the mapping": "EACCES",
        "host link": "ok:allowed",
        "host link into denied directory": "EACCES",
        "host link to denied file": "EACCES",
        "host link to denied directory": "EACCES",
        "host absolute link": absolute,
        "host hard link": "EACCES",
        "allowed file beside hard link": "ok:allowed",
        "host hard link into denied directory": "ok:token",
        "guest link": "EACCES",
        "guest directory link": "EACCES",
        "guest hard link": "EACCES",
        "rename over": "EACCES",
        "rename away": "EACCES",
        "unlink": "EACCES",
        "create inside": "EACCES",
        "link at the name": "EACCES",
    });
    if cfg!(windows) {
        expected["host junction"] = serde_json::json!("EPERM");
    }
    let mut report = serde_json::from_str::<serde_json::Value>(&printed).unwrap();
    // Enumeration may omit the denied alias, list its name, or fail when it looks the alias up.
    // If it succeeds, it must still list the allowed sibling.
    let listing = report
        .as_object_mut()
        .unwrap()
        .remove("host hard link listing");
    assert!(
        matches!(
            listing.as_ref().and_then(serde_json::Value::as_str),
            Some("EACCES" | "ok:allowed.txt" | "ok:allowed.txt,secret.txt")
        ),
        "host hard link listing: {listing:?}"
    );
    assert_eq!(report, expected);
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    for (file, content) in [
        ("secret/token", "token"),
        ("secret.txt", "secret"),
        ("hard/secret.txt", "secret"),
        ("decoy", "decoy"),
    ] {
        assert_eq!(std::fs::read_to_string(root.join(file)).unwrap(), content);
    }
    for absent in ["moved", "guest-hard-link", "secret/new"] {
        assert!(!root.join(absent).exists(), "{absent}");
    }
    assert_no_new_openvmm(&before);
}

/// Reports the workload's capabilities and the outcome of operations that would lift its mount
/// restrictions, given a read-only mapping and a file path in a read-write one.
const CONTAINMENT_PROBE: &str = r#"
import ctypes, errno, json, sys
libc = ctypes.CDLL(None, use_errno=True)
frozen, writable = sys.argv[1], sys.argv[2]
def call(name, *args):
    ctypes.set_errno(0)
    if getattr(libc, name)(*args) == 0:
        return "ok"
    return errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
def write(path):
    try:
        with open(path, "w") as file:
            file.write("x")
        return "ok"
    except OSError as error:
        return errno.errorcode.get(error.errno, str(error.errno))
with open("/proc/self/status") as file:
    status = dict(line.split(":", 1) for line in file.read().splitlines() if ":" in line)
with open("/proc/sys/user/max_user_namespaces") as file:
    user_namespaces = file.read().strip()
names = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs")
print(json.dumps({
    "capabilities": [status[name].strip() for name in names],
    "userNamespaces": user_namespaces,
    "write": write(writable),
    "writeFrozen": write(frozen + "/new"),
    "remount": call("mount", None, frozen.encode(), None, ctypes.c_ulong(32 | 4096), None),
    "tmpfs": call("mount", b"tmpfs", b"/tmp", b"tmpfs", ctypes.c_ulong(0), None),
    "export": call("mount", b"microvm", b"/mnt", b"virtiofs", ctypes.c_ulong(0), None),
    "unmount": call("umount2", frozen.encode(), 2),
    "unshareMount": call("unshare", 0x20000),
    "unshareUser": call("unshare", 0x10000000),
    "chroot": call("chroot", b"/tmp"),
}))
"#;

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn workloads_cannot_lift_their_mount_restrictions() {
    let state = tempfile::tempdir().unwrap();
    let host = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let (out, frozen) = (host.path().join("out"), host.path().join("frozen"));
    for directory in [&out, &frozen] {
        std::fs::create_dir(directory).unwrap();
    }
    let request = ProvisionRequest::new().with_filesystem(FilesystemPolicy {
        readonly_paths: vec![frozen.clone()],
        readwrite_paths: vec![out.clone()],
        ..FilesystemPolicy::default()
    });
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = started(&client, &backend, &request);
    let printed = python(
        &client,
        &sandbox.id,
        CONTAINMENT_PROBE,
        &[&guest(&frozen), &format!("{}/written", guest(&out))],
    );
    let report: serde_json::Value = serde_json::from_str(&printed).unwrap();

    // The workload stays root, with only the default container capabilities: CHOWN,
    // DAC_OVERRIDE, FOWNER, FSETID, KILL, SETGID, SETUID, NET_BIND_SERVICE, and AUDIT_WRITE.
    let (none, default) = ("0000000000000000", "00000000200004fb");
    assert_eq!(
        report["capabilities"],
        serde_json::json!([none, default, default, default, none, "1"]),
        "{report}"
    );
    assert_eq!(report["userNamespaces"], "0", "{report}");
    assert_eq!(report["write"], "ok", "{report}");
    assert_eq!(report["writeFrozen"], "EROFS", "{report}");
    for operation in [
        "remount",
        "tmpfs",
        "export",
        "unmount",
        "unshareMount",
        "chroot",
    ] {
        assert_eq!(report[operation], "EPERM", "{operation}: {report}");
    }
    assert_ne!(report["unshareUser"], "ok", "{report}");
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    assert!(out.join("written").is_file() && !frozen.join("new").exists());
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn replaced_host_objects_inside_a_writable_mapping_fail_the_next_start() {
    let state = tempfile::tempdir().unwrap();
    let host = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let out = host.path().join("out");
    let (cache, secret, moved) = (out.join("cache"), out.join("secret"), out.join("moved"));
    for directory in [&cache, &secret] {
        std::fs::create_dir_all(directory).unwrap();
    }
    let request = ProvisionRequest::new().with_filesystem(FilesystemPolicy {
        readwrite_paths: vec![out.clone(), cache.clone()],
        denied_paths: vec![secret.clone()],
        ..FilesystemPolicy::default()
    });
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = started(&client, &backend, &request);
    let id = &sandbox.id;
    assert_prints(&client, id, "planned");
    assert_graceful(client.stop(id));

    // A decoy at a pinned path fails the start until the planned object is back.
    for pinned in [&secret, &cache] {
        std::fs::rename(pinned, &moved).unwrap();
        std::fs::create_dir(pinned).unwrap();
        let error = client
            .start(id)
            .expect_err("a start must fail when a pinned object was replaced");
        assert_eq!(error.code(), ErrorCode::BackendError, "{error}");
        assert!(error.message().contains("provision it again"), "{error}");
        std::fs::remove_dir(pinned).unwrap();
        std::fs::rename(&moved, pinned).unwrap();
        client.start(id).unwrap();
        assert_prints(&client, id, "restored");
        assert_graceful(client.stop(id));
    }
    client.deprovision(&sandbox.release()).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn every_mapping_that_fits_the_openvmm_command_line_reaches_the_guest() {
    let state = tempfile::tempdir().unwrap();
    let host = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let request = |directories: &[PathBuf]| {
        ProvisionRequest::new().with_filesystem(FilesystemPolicy {
            readonly_paths: directories.to_vec(),
            ..FilesystemPolicy::default()
        })
    };
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());

    // The guest receives its bind mounts once it is ready, so the kernel command line does not
    // bound them, but OpenVMM's names every mapped path, within the 32,767 characters that Windows
    // allows a process. Long names, in paths that stay within 240 characters, reach that bound
    // sooner. Provisioning plans the mappings without a guest, so it finds the largest set that
    // fits.
    let name = "m".repeat(
        240usize
            .saturating_sub(host.path().as_os_str().len() + 4)
            .min(150),
    );
    let mut directories = Vec::new();
    loop {
        let index = directories.len();
        assert!(
            index < 1000,
            "{index} mappings fit the OpenVMM command line"
        );
        let directory = host.path().join(format!("{index:03}{name}"));
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("index"), format!("{index} ")).unwrap();
        directories.push(directory);
        match client.provision(&request(&directories)) {
            Ok(provisioned) => {
                client.deprovision(&provisioned.sandbox_id).unwrap();
            }
            Err(error) => {
                assert_eq!(error.code(), ErrorCode::PolicyValidation, "{error}");
                assert!(error.message().contains("command line"), "{error}");
                directories.pop();
                break;
            }
        }
    }
    let fitting = directories.len();
    assert!(
        fitting >= 2,
        "{fitting} mappings fit the OpenVMM command line"
    );
    let sandbox = started(&client, &backend, &request(&directories));
    // The mapped directories share their guest parent, so one glob reads them all, in order.
    let first = guest(&directories[0]);
    let (parent, _) = first.rsplit_once('/').unwrap();
    let output = run(
        &client,
        &sandbox.id,
        &["/bin/sh", "-c", r#"cat "$1"/*/index"#, "sh", parent],
    );
    let expected: String = (0..fitting).map(|index| format!("{index} ")).collect();
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        expected,
        "{output:?}"
    );
    eprintln!("{fitting} mappings fit the OpenVMM command line");
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    assert_no_new_openvmm(&before);
}

/// Reports the guest's interfaces, source address, and resolver, and whether it reaches the
/// gateway's DNS service, two host services that greet it, and a host-loopback service through
/// the gateway.
const NETWORK_PROBE: &str = r#"
import json, socket, sys
gateway, host, allowed, other, loopback = sys.argv[1:6]
def connect(address, port, greeted=True):
    try:
        with socket.create_connection((address, int(port)), timeout=3) as connection:
            return "reached:" + connection.recv(16).decode() if greeted else "reached"
    except OSError:
        return "blocked"
def source():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect((gateway, 53))
            return probe.getsockname()[0]
    except OSError:
        return "none"
def resolver():
    try:
        with open("/etc/resolv.conf") as file:
            return file.read()
    except OSError:
        return None
print(json.dumps({
    "interfaces": sorted(name for _, name in socket.if_nameindex()),
    "source": source(),
    "dns": connect(gateway, 53, greeted=False),
    "allowed": connect(host, allowed),
    "other": connect(host, other),
    "loopback": connect(gateway, loopback),
    "resolver": resolver(),
}))
"#;

/// Returns the host's IPv4 address on its default route.
fn host_address() -> Ipv4Addr {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    // Connecting a UDP socket selects a route and a source address without sending anything.
    socket
        .connect((Ipv4Addr::new(192, 0, 2, 1), 9))
        .expect("the host needs a default IPv4 route");
    match socket.local_addr().unwrap().ip() {
        IpAddr::V4(address) if !address.is_loopback() && !address.is_unspecified() => address,
        address => panic!("the host's default route uses {address}"),
    }
}

/// Host TCP services that greet every connection with their name until they are dropped.
struct Services {
    done: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Services {
    fn serve(listeners: Vec<(TcpListener, &'static str)>) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let threads = listeners
            .into_iter()
            .map(|(listener, greeting)| {
                listener.set_nonblocking(true).unwrap();
                let done = done.clone();
                thread::spawn(move || {
                    while !done.load(Ordering::Relaxed) {
                        match listener.accept() {
                            Ok((mut stream, _)) => {
                                let _ = stream.set_nonblocking(false);
                                let _ = stream.write_all(greeting.as_bytes());
                            }
                            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(20));
                            }
                            Err(error) => panic!("the {greeting} service failed: {error}"),
                        }
                    }
                })
            })
            .collect();
        Self { done, threads }
    }
}

impl Drop for Services {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn network_policies_are_enforced() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let host = host_address();
    // The guest must reach the host through its gateway rather than consider it on-link.
    let (guest_network, guest_address, gateway) = if host.octets()[..3] == [10, 0, 0] {
        ("10.0.1.2/24", "10.0.1.2", "10.0.1.1")
    } else {
        ("10.0.0.2/24", "10.0.0.2", "10.0.0.1")
    };
    let listen = |address: Ipv4Addr| TcpListener::bind((address, 0)).unwrap();
    let (allowed, other, loopback) = (listen(host), listen(host), listen(Ipv4Addr::LOCALHOST));
    let ports = [&allowed, &other, &loopback]
        .map(|listener| listener.local_addr().unwrap().port().to_string());
    let _services = Services::serve(vec![
        (allowed, "allowed"),
        (other, "other"),
        (loopback, "loopback"),
    ]);
    let backend = backend_with(state.path(), false, |setup| {
        setup.defaults.guest_network = guest_network.to_owned();
    });
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let host_rule = || NetworkRule::to(format!("{host}/32"));
    let host_network = format!("{}/24", Ipv4Addr::from(u32::from(host) & 0xffff_ff00));
    let excluding_host = || NetworkRule {
        to: vec![NetworkPeer {
            cidr: host_network.clone(),
            except: vec![format!("{host}/32")],
        }],
        ports: Vec::new(),
    };
    let contained = |egress: EgressPolicy| NetworkPolicy {
        egress,
        ..NetworkPolicy::deny_all()
    };
    // Each case lists whether the guest reaches the gateway's DNS service, the allowed host
    // service, and the other host service. No case reaches the host's loopback.
    let cases = [
        (
            "no device",
            NetworkPolicy::deny_all(),
            [false, false, false],
        ),
        (
            "allow",
            NetworkPolicy::egress(Access::Allow),
            [true, true, true],
        ),
        (
            "host allow rule",
            contained(
                EgressPolicy::new(Access::Deny)
                    .with_allow(host_rule().on_port(Protocol::Tcp, ports[0].parse().unwrap())),
            ),
            [false, true, false],
        ),
        (
            "allow exclusion is rule local",
            contained(
                EgressPolicy::new(Access::Deny)
                    .with_allow(excluding_host())
                    .with_allow(host_rule().on_port(Protocol::Tcp, ports[0].parse().unwrap())),
            ),
            [false, true, false],
        ),
        (
            "deny exclusion follows default",
            contained(EgressPolicy::new(Access::Allow).with_deny(excluding_host())),
            [true, true, true],
        ),
        (
            "explicit deny takes precedence",
            contained(
                EgressPolicy::new(Access::Deny)
                    .with_allow(host_rule())
                    .with_deny(host_rule().on_port(Protocol::Tcp, ports[1].parse().unwrap())),
            ),
            [false, true, false],
        ),
        (
            "host deny rule",
            contained(EgressPolicy::new(Access::Allow).with_deny(host_rule())),
            [true, false, false],
        ),
        (
            "gateway DNS rule",
            contained(
                EgressPolicy::new(Access::Deny)
                    .with_allow(NetworkRule::to(gateway).on_port(Protocol::Tcp, 53)),
            ),
            [true, false, false],
        ),
    ];
    let host_text = host.to_string();
    let reached = |yes: bool, greeting: &str| match (yes, greeting) {
        (false, _) => "blocked".to_owned(),
        (true, "") => "reached".to_owned(),
        (true, greeting) => format!("reached:{greeting}"),
    };
    let gateway_resolver = serde_json::json!(format!("nameserver {gateway}\n"));
    for (name, policy, [dns, allowed, other]) in cases {
        let nic = name != "no device";
        let sandbox = started(
            &client,
            &backend,
            &ProvisionRequest::new().with_network(policy),
        );
        let printed = python(
            &client,
            &sandbox.id,
            NETWORK_PROBE,
            &[gateway, &host_text, &ports[0], &ports[1], &ports[2]],
        );
        let mut report: serde_json::Value = serde_json::from_str(&printed).unwrap();
        let fields = report.as_object_mut().unwrap();
        let resolver = fields.remove("resolver");
        let interfaces = fields.remove("interfaces").unwrap();
        let (interface_count, source) = if nic { (2, guest_address) } else { (1, "none") };
        assert!(
            interfaces.as_array().unwrap().len() == interface_count
                && interfaces
                    .as_array()
                    .unwrap()
                    .contains(&serde_json::json!("lo")),
            "{name}: interfaces {interfaces}"
        );
        assert_eq!(
            report,
            serde_json::json!({
                "source": source,
                "dns": reached(dns, ""),
                "allowed": reached(allowed, "allowed"),
                "other": reached(other, "other"),
                "loopback": "blocked",
            }),
            "{name}"
        );
        // The guest names its gateway as resolver only when it may reach its DNS service.
        assert_eq!(
            resolver.as_ref() == Some(&gateway_resolver),
            dns,
            "{name}: resolver {resolver:?}"
        );
        assert_graceful(client.stop(&sandbox.id));
        client.deprovision(&sandbox.release()).unwrap();
    }
    assert_no_new_openvmm(&before);
}

/// Reports the guest's proxy variables and whether it reaches the proxy, the proxy's port over
/// UDP, another host loopback port, and a host service.
const PROXY_PROBE: &str = r#"
import json, os, socket, sys
gateway, proxy, other, host, service = sys.argv[1:6]
def connect(address, port):
    try:
        with socket.create_connection((address, int(port)), timeout=3) as connection:
            return "reached:" + connection.recv(16).decode()
    except OSError:
        return "blocked"
def datagram(address, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.settimeout(3)
            probe.sendto(b"ping", (address, int(port)))
            return "reached:" + probe.recv(16).decode()
    except OSError:
        return "blocked"
names = ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"]
print(json.dumps({
    "variables": {name: os.environ.get(name) for name in names},
    "proxy": connect(gateway, proxy),
    "proxyUdp": datagram(gateway, proxy),
    "other": connect(gateway, other),
    "service": connect(host, service),
}))
"#;

/// A host UDP service that answers every datagram with `reply` until it is dropped.
struct DatagramService {
    done: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl DatagramService {
    fn serve(socket: UdpSocket, reply: &'static str) -> Self {
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let stop = done.clone();
        let thread = thread::spawn(move || {
            let mut buffer = [0u8; 64];
            while !stop.load(Ordering::Relaxed) {
                if let Ok((_, peer)) = socket.recv_from(&mut buffer) {
                    let _ = socket.send_to(reply.as_bytes(), peer);
                }
            }
        });
        Self {
            done,
            thread: Some(thread),
        }
    }
}

impl Drop for DatagramService {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Binds a TCP listener and a UDP socket on one loopback port.
///
/// Nothing reserves a port that the OS gives one protocol for the other: another process may hold
/// it, and Windows can exclude ranges of ports for one protocol only. The OS also hands out each
/// protocol's ports in sequence, which then crosses such a range port by port. This tries ports of
/// the dynamic range at random instead, until both binds accept one.
fn tcp_and_udp_on_one_port() -> (TcpListener, UdpSocket) {
    let refused =
        |kind: ErrorKind| matches!(kind, ErrorKind::AddrInUse | ErrorKind::PermissionDenied);
    let random = RandomState::new();
    for attempt in 0..100_u32 {
        let port = 49152 + u16::try_from(random.hash_one(attempt) % 16384).unwrap();
        let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(listener) => listener,
            Err(error) if refused(error.kind()) => continue,
            Err(error) => panic!("cannot bind TCP on loopback port {port}: {error}"),
        };
        match UdpSocket::bind((Ipv4Addr::LOCALHOST, port)) {
            Ok(socket) => return (listener, socket),
            Err(error) if refused(error.kind()) => {}
            Err(error) => panic!("cannot bind UDP on loopback port {port}: {error}"),
        }
    }
    panic!("no loopback port that was tried accepted both TCP and UDP");
}

/// The guest network and gateway for `host`, chosen so that the guest reaches the host through
/// its gateway rather than consider it on-link.
fn guest_network_for(host: Ipv4Addr) -> (&'static str, &'static str) {
    if host.octets()[..3] == [10, 0, 0] {
        ("10.0.1.2/24", "10.0.1.1")
    } else {
        ("10.0.0.2/24", "10.0.0.1")
    }
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn a_loopback_proxy_is_the_only_way_out() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let host = host_address();
    let (guest_network, gateway) = guest_network_for(host);
    let (proxy, datagrams) = tcp_and_udp_on_one_port();
    let port = proxy.local_addr().unwrap().port();
    let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let service = TcpListener::bind((host, 0)).unwrap();
    let ports =
        [&other, &service].map(|listener| listener.local_addr().unwrap().port().to_string());
    let _services = Services::serve(vec![
        (proxy, "proxy"),
        (other, "other"),
        (service, "service"),
    ]);
    // A UDP service on the proxy's port proves that only TCP reaches the proxy.
    let _datagrams = DatagramService::serve(datagrams, "udp");
    let backend = backend_with(state.path(), false, |setup| {
        setup.defaults.guest_network = guest_network.to_owned();
    });
    let client = AciEdgeSandbox::from_shared(backend.clone());

    // A proxy is a separate connectivity model from direct egress.
    for network in [
        NetworkPolicy::egress(Access::Allow),
        NetworkPolicy {
            egress: EgressPolicy::new(Access::Deny)
                .with_allow(NetworkRule::to(format!("{host}/32"))),
            ..NetworkPolicy::deny_all()
        },
    ] {
        let request = ProvisionRequest::new()
            .with_network(network)
            .with_network_proxy(format!("http://127.0.0.1:{port}"));
        assert_eq!(
            failure(client.provision(&request)),
            ErrorCode::PolicyValidation
        );
    }
    for url in [
        format!("http://192.0.2.1:{port}"),
        format!("http://[::1]:{port}"),
        "http://127.0.0.1".to_owned(),
    ] {
        let request = ProvisionRequest::new()
            .with_network(NetworkPolicy::deny_all())
            .with_network_proxy(url);
        assert_eq!(
            failure(client.provision(&request)),
            ErrorCode::PolicyValidation
        );
    }

    let sandbox = started(
        &client,
        &backend,
        &ProvisionRequest::new()
            .with_network(NetworkPolicy::deny_all())
            .with_network_proxy(format!("http://localhost:{port}")),
    );
    let host_text = host.to_string();
    let printed = python(
        &client,
        &sandbox.id,
        PROXY_PROBE,
        &[gateway, &port.to_string(), &ports[0], &host_text, &ports[1]],
    );
    let url = format!("http://{gateway}:{port}");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&printed).unwrap(),
        serde_json::json!({
            "variables": {
                "HTTP_PROXY": url,
                "HTTPS_PROXY": url,
                "http_proxy": url,
                "https_proxy": url,
                "NO_PROXY": "localhost,127.0.0.1",
                "no_proxy": "localhost,127.0.0.1",
            },
            "proxy": "reached:proxy",
            "proxyUdp": "blocked",
            "other": "blocked",
            "service": "blocked",
        })
    );
    // Only the guest sets the proxy variables.
    for name in ["HTTP_PROXY", "https_proxy", "No_Proxy"] {
        let request = ExecRequest::command_line("true")
            .with_env(format!("{name}=http://192.0.2.1:3128"))
            .with_inherit_default_env(true);
        assert_eq!(
            failure(client.exec(&sandbox.id, &request)),
            ErrorCode::PolicyValidation
        );
    }
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    assert_no_new_openvmm(&before);
}

/// Serves one TCP connection and one UDP datagram on the given guest ports, then exits. It gives
/// up after 30 seconds without the host, rather than wait for the command's timeout.
const FORWARD_LISTENER: &str = r#"
import socket, sys
tcp = socket.create_server(("0.0.0.0", int(sys.argv[1])))
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("0.0.0.0", int(sys.argv[2])))
tcp.settimeout(30)
udp.settimeout(30)
connection, _ = tcp.accept()
connection.sendall(b"forwarded")
connection.close()
data, peer = udp.recvfrom(16)
udp.sendto(b"udp:" + data, peer)
print("served")
"#;

/// Serves one TCP connection on the given guest port of every guest address, which host-loopback
/// access publishes on host loopback without a forward, then exits. It prints `ready` once it
/// listens and gives up after 30 seconds without the host.
const PUBLISHED_LISTENER: &str = r#"
import socket, sys
listener = socket.create_server(("0.0.0.0", int(sys.argv[1])))
listener.settimeout(30)
print("ready", flush=True)
connection, _ = listener.accept()
connection.sendall(b"published")
connection.close()
print("served")
"#;

/// Returns a host loopback port that is free now.
fn free_loopback_port(udp: bool) -> u16 {
    if udp {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    } else {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn host_loopback_is_bidirectional_and_explicit_forwards_still_work() {
    use std::io::Read;
    use std::net::TcpStream;

    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let host = host_address();
    let (guest_network, gateway) = guest_network_for(host);
    let loopback = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let loopback_port = loopback.local_addr().unwrap().port().to_string();
    let _services = Services::serve(vec![(loopback, "loopback")]);
    let backend = backend_with(state.path(), false, |setup| {
        setup.defaults.guest_network = guest_network.to_owned();
    });
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let mut open = NetworkPolicy::egress(Access::Allow);
    open.ingress.host_loopback = Some(Access::Allow);
    let forwarded = |network: NetworkPolicy, tcp_port: u16, udp_port: u16| {
        let spec = SandboxSpec::new()
            .with_host_loopback_forward(HostLoopbackForward::new(
                ForwardProtocol::Tcp,
                tcp_port,
                8080,
            ))
            .with_host_loopback_forward(HostLoopbackForward::new(
                ForwardProtocol::Udp,
                udp_port,
                8081,
            ));
        (ProvisionRequest::new().with_network(network), spec)
    };

    // Forwards without host-loopback access, and forwards whose replies egress would drop, fail
    // before any VM exists.
    let mut closed = open.clone();
    closed.egress =
        EgressPolicy::new(Access::Deny).with_allow(NetworkRule::to(format!("{host}/32")));
    for (request, spec) in [
        forwarded(NetworkPolicy::egress(Access::Allow), 18080, 18081),
        forwarded(closed, 18080, 18081),
    ] {
        assert_eq!(
            failure(client.provision_with(&request, &spec)),
            ErrorCode::PolicyValidation
        );
    }

    // Without a forward, the host reaches a workload listener on a non-loopback guest address at
    // the same port of host loopback.
    let published_port = free_loopback_port(false);
    let generic = started(
        &client,
        &backend,
        &ProvisionRequest::new().with_network(open.clone()),
    );
    let published_argument = published_port.to_string();
    let mut serving = client
        .exec(
            &generic.id,
            &python_request(PUBLISHED_LISTENER, &[published_argument.as_str()]),
        )
        .unwrap();
    let mut stdout = BufReader::new(serving.take_stdout().unwrap());
    let mut ready = String::new();
    stdout.read_line(&mut ready).unwrap();
    assert_eq!(ready, "ready\n");
    let deadline = Instant::now() + Duration::from_secs(30);
    let greeting = loop {
        let mut text = String::new();
        let answered = TcpStream::connect((Ipv4Addr::LOCALHOST, published_port))
            .and_then(|mut stream| {
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                stream.read_to_string(&mut text)
            })
            .is_ok_and(|_| !text.is_empty());
        if answered || Instant::now() > deadline {
            break text;
        }
        thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(greeting, "published");
    let mut served = String::new();
    stdout.read_to_string(&mut served).unwrap();
    assert_eq!(served, "served\n");
    assert_eq!(serving.wait().unwrap(), ExecOutcome::Exited(0));
    assert_graceful(client.stop(&generic.id));
    client.deprovision(&generic.release()).unwrap();

    // OpenVMM binds the host ports when it starts, and another process can take a port released
    // here before then, so a failed start is retried with other ports.
    let mut retries = 0;
    let (sandbox, tcp_port, udp_port) = loop {
        let (tcp_port, udp_port) = (free_loopback_port(false), free_loopback_port(true));
        let (request, spec) = forwarded(open.clone(), tcp_port, udp_port);
        let sandbox = provision_spec(&client, &backend, &request, &spec);
        match client.start(&sandbox.id) {
            Ok(_) => break (sandbox, tcp_port, udp_port),
            Err(error) if retries < 2 => {
                retries += 1;
                eprintln!("starting with ports {tcp_port} and {udp_port} failed: {error}");
            }
            Err(error) => panic!("starting with ports {tcp_port} and {udp_port} failed: {error}"),
        }
    };
    let listener = thread::scope(|scope| {
        let served =
            scope.spawn(|| python(&client, &sandbox.id, FORWARD_LISTENER, &["8080", "8081"]));
        // OpenVMM accepts on the host before the guest listens, so retry until the guest
        // answers.
        let deadline = Instant::now() + Duration::from_secs(30);
        let greeting = loop {
            let mut text = String::new();
            let answered = TcpStream::connect((Ipv4Addr::LOCALHOST, tcp_port))
                .and_then(|mut stream| {
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    stream.read_to_string(&mut text)
                })
                .is_ok_and(|_| !text.is_empty());
            if answered || Instant::now() > deadline {
                break text;
            }
            thread::sleep(Duration::from_millis(200));
        };
        assert_eq!(greeting, "forwarded");
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut reply = [0u8; 16];
        let received = (0..30).find_map(|_| {
            socket
                .send_to(b"ping", (Ipv4Addr::LOCALHOST, udp_port))
                .ok()?;
            socket.recv(&mut reply).ok()
        });
        assert_eq!(
            received.map(|length| &reply[..length]),
            Some(&b"udp:ping"[..])
        );
        served.join().unwrap()
    });
    assert_eq!(listener, "served\n");
    // Allowed host loopback also lets the guest reach host loopback services at its gateway.
    let printed = python(
        &client,
        &sandbox.id,
        "import socket, sys\nwith socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=3) as c: print(c.recv(16).decode())",
        &[gateway, &loopback_port],
    );
    assert_eq!(printed, "loopback\n");
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    assert_no_new_openvmm(&before);
}

#[test]
#[ignore = "requires an approved private library, edge initramfs, GPT image, and a hypervisor host"]
fn exec_environments_layer_over_the_guest_defaults() {
    let state = tempfile::tempdir().unwrap();
    let before = openvmm_processes();
    let backend = backend(state.path());
    let client = AciEdgeSandbox::from_shared(backend.clone());
    let sandbox = started(&client, &backend, &ProvisionRequest::new());
    let report = ExecRequest::argv([
        "/bin/sh",
        "-c",
        "pwd; printf '%s|%s|%s' \"$A\" \"$B\" \"$PATH\"",
    ]);
    let output = exec(
        &client,
        &sandbox.id,
        &report
            .clone()
            .with_cwd("/tmp")
            .with_envs(["A=1", "B=two words", "A=one"])
            .with_inherit_default_env(true),
    );
    assert_eq!(output.outcome, ExecOutcome::Exited(0), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "/tmp\none|two words|/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    );
    // The request's PATH replaces the default.
    let output = exec(
        &client,
        &sandbox.id,
        &report
            .clone()
            .with_env("PATH=/bin")
            .with_inherit_default_env(true),
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), "/\n||/bin");
    // The largest environment the backend accepts reaches the workload, also when its control
    // characters take six bytes each in the guest's encoding.
    let value = "\u{1}".repeat(131);
    let output = exec(
        &client,
        &sandbox.id,
        &ExecRequest::argv([
            "/bin/sh",
            "-c",
            "exec python3 -c \"$1\"",
            "sh",
            "import os; print(sum(name[0] == 'V' for name in os.environ), \
             len(os.environ['V000']), len(os.environ['V239']))",
        ])
        .with_envs((0..240).map(|index| format!("V{index:03}={value}")))
        .with_inherit_default_env(true),
    );
    assert_eq!(output.outcome, ExecOutcome::Exited(0), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "240 131 131\n");
    // A missing working directory or command fails the command, not the sandbox.
    let output = exec(
        &client,
        &sandbox.id,
        &report.clone().with_cwd("/nonexistent"),
    );
    assert_eq!(
        output.outcome,
        ExecOutcome::Failed(ExecFailure::WorkingDirectory),
        "{output:?}"
    );
    let output = run(&client, &sandbox.id, &["/nonexistent/command"]);
    assert_eq!(
        output.outcome,
        ExecOutcome::Failed(ExecFailure::LaunchFailed),
        "{output:?}"
    );
    // The guest layers the environment over its defaults; it cannot replace them.
    for request in [
        report.clone().with_env("A=1"),
        report.clone().with_cwd("relative"),
    ] {
        assert_eq!(
            failure(client.exec(&sandbox.id, &request)),
            ErrorCode::PolicyValidation
        );
    }
    assert_prints(&client, &sandbox.id, "still-running");
    assert_graceful(client.stop(&sandbox.id));
    client.deprovision(&sandbox.release()).unwrap();
    assert_no_new_openvmm(&before);
}
