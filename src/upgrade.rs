//! The installed supervisor verifies each release and keeps the previous worker until a trial reports.
//! Linux runs signed workers from sealed memory. Desktop installers run this supervisor as their user.

#[cfg(any(target_os = "macos", windows))]
mod desktop;
#[cfg(any(target_os = "macos", windows))]
pub(crate) use desktop::watch_supervisor;

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
#[cfg(any(target_os = "linux", windows))]
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use ring::signature::{UnparsedPublicKey, ED25519};
#[cfg(target_os = "linux")]
use rustix::fs::{fcntl_add_seals, memfd_create, MemfdFlags, SealFlags};
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};
use tokio::time::{interval, timeout, MissedTickBehavior};

pub(crate) const PROBE_ENV: &str = "MONITOR_AGENT_UPGRADE_PROBE";

const PUBLIC_KEY: [u8; 32] = [
    0x13, 0xeb, 0x56, 0xb2, 0xfd, 0xe9, 0xb4, 0xc1, 0xd0, 0x04, 0x7e, 0x63, 0x1d, 0xd4, 0xd1, 0xf7, 0x85,
    0x23, 0xd5, 0xe5, 0x27, 0x2e, 0x78, 0x80, 0xfc, 0xd3, 0x9e, 0xce, 0xd5, 0x1d, 0x05, 0x18,
];
#[cfg(target_os = "linux")]
const TARGET: &str = std::env::consts::ARCH;
const SIGNATURE_LEN: usize = 64;
const MAX_BUNDLE: usize = (16 << 20) + SIGNATURE_LEN;
const MAX_SAVED: usize = MAX_BUNDLE + 64;
const POLL_INTERVAL: Duration = Duration::from_secs(15);
const TRIAL_LIMIT: Duration = Duration::from_secs(45);
const INSTALLED_VERSION: &str = env!("CARGO_PKG_VERSION");
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn version(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.split('.');
    let result = (parts.next()?.parse().ok()?, parts.next()?.parse().ok()?, parts.next()?.parse().ok()?);
    (parts.next().is_none() && text == format!("{}.{}.{}", result.0, result.1, result.2)).then_some(result)
}

fn newer(candidate: &str, current: &str) -> bool {
    matches!((version(candidate), version(current)), (Some(a), Some(b)) if a > b)
}

fn verified_bundle<'a>(key: &[u8], bundle: &'a [u8]) -> Result<&'a [u8]> {
    let (sig, binary) = bundle.split_at_checked(SIGNATURE_LEN).context("missing Agent signature")?;
    if bundle.len() > MAX_BUNDLE {
        bail!("Agent package exceeds the download limit");
    }
    if !built_for_host(binary) {
        bail!("Agent package has the wrong executable format or architecture");
    }
    UnparsedPublicKey::new(&ED25519, key)
        .verify(binary, sig)
        .map_err(|_| anyhow::anyhow!("invalid Agent signature"))?;
    Ok(binary)
}

#[cfg(target_os = "linux")]
fn built_for_host(binary: &[u8]) -> bool {
    let machine = match TARGET {
        "x86_64" => 62u16,
        "aarch64" => 183,
        _ => return false,
    };
    binary.starts_with(b"\x7fELF\x02\x01") && binary.get(18..20) == Some(&machine.to_le_bytes())
}

#[cfg(any(target_os = "macos", windows))]
use desktop::built_for_host;

struct Program {
    version: String,
    #[cfg(target_os = "linux")]
    file: Option<File>,
    #[cfg(any(target_os = "macos", windows))]
    executable: Option<desktop::Executable>,
}

struct Worker {
    child: Child,
    // Child::wait would close stdin. Keep the write end alive until this worker is dropped.
    #[cfg(any(target_os = "macos", windows))]
    _lifetime: tokio::process::ChildStdin,
}

impl Program {
    fn original() -> Self {
        Self {
            version: INSTALLED_VERSION.to_owned(),
            #[cfg(target_os = "linux")]
            file: None,
            #[cfg(any(target_os = "macos", windows))]
            executable: None,
        }
    }

    fn command(&self) -> Result<Command> {
        #[cfg(target_os = "linux")]
        let installed = match &self.file {
            Some(file) => PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd())),
            None => std::env::current_exe()?,
        };
        #[cfg(any(target_os = "macos", windows))]
        let installed = match &self.executable {
            Some(executable) => executable.path.clone(),
            None => std::env::current_exe()?,
        };
        let mut command = Command::new(installed);
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        command.kill_on_drop(true).env_remove(PROBE_ENV);
        Ok(command)
    }

    async fn from_bundle(
        target: &str,
        bundle: &[u8],
        _directory: &Path,
        _active: Option<&Self>,
    ) -> Result<Self> {
        let binary = verified_bundle(&PUBLIC_KEY, bundle)?;
        #[cfg(target_os = "linux")]
        let program = Self { version: target.to_owned(), file: Some(sealed_binary(binary)?) };
        #[cfg(any(target_os = "macos", windows))]
        let program = Self {
            version: target.to_owned(),
            executable: Some(desktop::Executable::write(
                _directory,
                binary,
                _active.and_then(|active| active.executable.as_ref()),
            )?),
        };
        let result = timeout(Duration::from_secs(5), program.command()?.arg("--version").output()).await??;
        if !result.status.success() || std::str::from_utf8(&result.stdout)?.trim() != target {
            bail!("the signed Agent binary does not match the requested version");
        }
        Ok(program)
    }

    fn launch(&self, args: &[OsString], trial: bool) -> Result<Worker> {
        let mut command = self.command()?;
        command.args(args);
        #[cfg(target_os = "linux")]
        command.stdin(Stdio::null());
        #[cfg(any(target_os = "macos", windows))]
        command.stdin(Stdio::piped()).env(desktop::PARENT_PIPE_ENV, "1");
        if trial {
            command.stdout(Stdio::piped()).env(PROBE_ENV, "1");
        }
        #[allow(unused_mut)]
        let mut child = command.spawn()?;
        Ok(Worker {
            #[cfg(any(target_os = "macos", windows))]
            _lifetime: child.stdin.take().context("missing Agent supervisor pipe")?,
            child,
        })
    }
}

#[cfg(target_os = "linux")]
fn sealed_binary(binary: &[u8]) -> Result<File> {
    let flags = MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING;
    let fd = match memfd_create("monitor-agent", flags | MemfdFlags::EXEC) {
        Err(rustix::io::Errno::INVAL) => memfd_create("monitor-agent", flags)?,
        result => result?,
    };
    let mut file = File::from(fd);
    file.write_all(binary)?;
    fcntl_add_seals(&file, SealFlags::GROW | SealFlags::SHRINK | SealFlags::WRITE | SealFlags::SEAL)?;
    Ok(file)
}

#[derive(Deserialize)]
struct PollReply {
    upgrade: Option<Offer>,
}

#[derive(Deserialize)]
struct Offer {
    id: u64,
    version: String,
}

struct Hub<'a> {
    base: String,
    token: &'a str,
}

impl Hub<'_> {
    async fn request(
        &self,
        path: &str,
        json: Option<String>,
        limit: usize,
        seconds: &str,
    ) -> Result<Vec<u8>> {
        #[cfg(windows)]
        let curl = PathBuf::from(std::env::var_os("SystemRoot").context("missing SystemRoot")?)
            .join("System32")
            .join("curl.exe");
        #[cfg(target_os = "macos")]
        let curl = "/usr/bin/curl";
        #[cfg(target_os = "linux")]
        let curl = "curl";
        let mut command = Command::new(curl);
        #[cfg(windows)]
        command.creation_flags(CREATE_NO_WINDOW);
        command
            .args([
                "-q",
                "--fail",
                "--silent",
                "--show-error",
                "--globoff",
                "--no-location",
                "--proto",
                "=https,http",
                "--max-time",
                seconds,
                "--header",
                "@-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_remove("MONITOR_TOKEN")
            .kill_on_drop(true);
        if let Some(json) = json {
            command.args(["--header", "Content-Type: application/json", "--data-binary"]).arg(json);
        }
        let mut child =
            command.arg("--").arg(format!("{}{path}", self.base)).spawn().context("starting curl")?;
        let mut input = child.stdin.take().context("missing curl input")?;
        input.write_all(format!("Authorization: Bearer {}\n", self.token).as_bytes()).await?;
        drop(input);
        let mut data = Vec::new();
        child
            .stdout
            .take()
            .context("missing curl output")?
            .take((limit + 1) as u64)
            .read_to_end(&mut data)
            .await?;
        if data.len() > limit {
            bail!("Hub response exceeds the size limit");
        }
        if !child.wait().await?.success() {
            bail!("could not download the Agent update from the Hub");
        }
        Ok(data)
    }

    async fn poll(&self, version: &str) -> Result<Option<Offer>> {
        #[cfg(target_os = "linux")]
        let path = format!("/api/agent/upgrade?version={version}");
        #[cfg(any(target_os = "macos", windows))]
        let path = format!("/api/agent/upgrade/desktop?version={version}&target={}", desktop::TARGET);
        let data = self.request(&path, None, 1024, "10").await?;
        Ok(serde_json::from_slice::<PollReply>(&data)?.upgrade)
    }

    async fn download(&self, id: u64) -> Result<Vec<u8>> {
        #[cfg(any(target_os = "macos", windows))]
        use desktop::TARGET;
        self.request(&format!("/api/agent/upgrade/{TARGET}/{id}"), None, MAX_BUNDLE, "80").await
    }

    async fn failed(&self, id: u64) {
        let _ = self
            .request("/api/agent/upgrade", Some(serde_json::json!({ "id": id }).to_string()), 1024, "10")
            .await;
    }
}

async fn saved_program(path: &Path, directory: &Path) -> Result<Program> {
    let mut bytes = Vec::new();
    File::open(path)?.take((MAX_SAVED + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SAVED {
        bail!("stored Agent package exceeds the size limit");
    }
    let delimiter =
        bytes.iter().position(|byte| *byte == b'\n').context("stored Agent package has no version")?;
    let target = std::str::from_utf8(&bytes[..delimiter])?;
    if !newer(target, INSTALLED_VERSION) {
        bail!("stored Agent is no newer than the installed launcher");
    }
    Program::from_bundle(target, &bytes[delimiter + 1..], directory, None).await
}

fn stage(path: &Path, target: &str, bundle: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(target_os = "linux")]
    options.create(true).truncate(true).mode(0o600).custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    #[cfg(any(target_os = "macos", windows))]
    desktop::recreate_file(&mut options, path)?;
    let mut file = options.open(path)?;
    writeln!(file, "{target}")?;
    file.write_all(bundle)?;
    file.sync_all()?;
    Ok(())
}

async fn ready(child: &mut Child) -> Result<()> {
    let mut output = BufReader::new(child.stdout.take().context("missing Agent readiness output")?).take(128);
    let mut line = String::new();
    let read = timeout(TRIAL_LIMIT, output.read_line(&mut line))
        .await
        .context("new Agent did not report in time")??;
    if read == 0 || line.trim_end() != crate::UPDATE_READY || child.try_wait()?.is_some() {
        bail!("the new Agent stopped before becoming ready");
    }
    Ok(())
}

async fn activate(
    worker: &mut Worker,
    active: &Program,
    candidate: &Program,
    args: &[OsString],
    staged: &Path,
    saved: &Path,
) -> Result<()> {
    // The previous version is still recorded on disk until the trial reports to the Hub.
    if worker.child.try_wait()?.is_none() {
        worker.child.kill().await?;
    }
    let trial = async {
        let mut next = candidate.launch(args, true)?;
        if let Err(error) = ready(&mut next.child).await {
            let _ = next.child.kill().await;
            return Err(error);
        }
        if let Err(error) = fs::rename(staged, saved) {
            let _ = next.child.kill().await;
            return Err(error.into());
        }
        Ok(next)
    }
    .await;
    match trial {
        Ok(next) => {
            *worker = next;
            Ok(())
        }
        Err(error) => {
            *worker = active.launch(args, false).context("restarting the previous Agent")?;
            Err(error)
        }
    }
}

async fn run(hub: Option<Hub<'_>>, directory: &Path, args: &[OsString]) -> Result<()> {
    let saved = directory.join("current.bundle");
    let staged = directory.join("staged.bundle");
    let mut active = if saved.exists() {
        saved_program(&saved, directory).await.unwrap_or_else(|error| {
            eprintln!("starting the installed Agent: {error:#}");
            Program::original()
        })
    } else {
        Program::original()
    };
    let mut worker = active.launch(args, false)?;
    let Some(hub) = hub else {
        eprintln!("managed upgrades require an HTTPS Hub or a loopback address");
        let status = worker.child.wait().await?;
        bail!("Agent process exited: {status}");
    };
    let mut ticker = interval(POLL_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut attempted = None;
    loop {
        tokio::select! {
            child = worker.child.wait() => {
                let status = child?;
                bail!("Agent process exited: {status}");
            }
            _ = ticker.tick() => {
                let Ok(Some(offer)) = hub.poll(&active.version).await else { continue };
                if attempted == Some(offer.id) {
                    continue;
                }
                attempted = Some(offer.id);
                let result: Result<Program> = async {
                    if !newer(&offer.version, &active.version) {
                        bail!("refusing a managed upgrade to a version that is not newer");
                    }
                    let bundle = hub.download(offer.id).await?;
                    let candidate = Program::from_bundle(&offer.version, &bundle, directory, Some(&active)).await?;
                    stage(&staged, &offer.version, &bundle)?;
                    activate(&mut worker, &active, &candidate, args, &staged, &saved).await?;
                    Ok(candidate)
                }.await;
                match result {
                    Ok(candidate) => {
                        eprintln!("Agent upgraded to {}", candidate.version);
                        active = candidate;
                        let _ = hub.poll(&active.version).await;
                    }
                    Err(error) => {
                        eprintln!("managed Agent upgrade to {} failed: {error:#}", offer.version);
                        hub.failed(offer.id).await;
                    }
                }
            }
        }
    }
}

pub(crate) async fn supervise(url: &str, token: &str) -> Result<()> {
    #[cfg(target_os = "linux")]
    if rustix::process::geteuid().is_root() {
        bail!("managed upgrades must run under the unprivileged monitor-agent user");
    }
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        bail!("the Agent token cannot be sent in an HTTP header");
    }
    let base = url.strip_suffix("/api/agent/ws").context("invalid Hub session URL")?;
    let secure = base.strip_prefix("wss://").map(|rest| format!("https://{rest}"));
    let loopback =
        base.strip_prefix("ws://").filter(|_| crate::is_loopback(base)).map(|rest| format!("http://{rest}"));
    let hub = secure.or(loopback).map(|base| Hub { base, token });
    #[cfg(target_os = "linux")]
    let directory = std::env::var_os("MONITOR_AGENT_UPDATE_STATE")
        .map_or_else(|| PathBuf::from("/var/lib/monitor-agent"), PathBuf::from);
    #[cfg(any(target_os = "macos", windows))]
    let directory = desktop::state_directory()?;
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    options.mode(0o600);
    #[cfg(target_os = "linux")]
    options.custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32);
    let lock = options.open(directory.join("supervisor.lock"))?;
    lock.try_lock().context("another managed Agent is already running")?;
    let args: Vec<_> = std::env::args_os().skip(2).collect();
    #[cfg(windows)]
    return run(hub, &directory, &args).await;
    #[cfg(unix)]
    wait_for_stop(run(hub, &directory, &args)).await
}

#[cfg(unix)]
async fn wait_for_stop(run: impl std::future::Future<Output = Result<()>>) -> Result<()> {
    let mut stop = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    tokio::select! {
        result = run => result,
        _ = stop.recv() => Ok(()),
        _ = interrupt.recv() => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_canonical_forward_versions_are_eligible() {
        assert!(newer("1.3.10", "1.3.9"));
        for target in ["1.3.9", "1.2.99", "01.4.0", "1.4.0-beta", "+1.4.0", "1.4.0/1"] {
            assert!(!newer(target, "1.3.9"), "{target}");
        }
    }

    #[test]
    fn signed_packages_reject_different_bytes_and_the_wrong_architecture() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        #[cfg(target_os = "linux")]
        let (mut binary, machine_offset) = {
            let mut elf = [0u8; 32];
            elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
            let machine = if TARGET == "x86_64" { 62u16 } else { 183 };
            elf[18..20].copy_from_slice(&machine.to_le_bytes());
            (elf.to_vec(), 18)
        };
        #[cfg(any(target_os = "macos", windows))]
        let (mut binary, machine_offset) = {
            let binary = desktop::test_binary();
            let offset = binary.len() - if cfg!(windows) { 2 } else { 4 };
            (binary, offset)
        };
        let mut bundle = key.sign(&binary).as_ref().to_vec();
        bundle.extend(&binary);
        assert_eq!(verified_bundle(key.public_key().as_ref(), &bundle).unwrap(), binary);
        bundle[0] ^= 1;
        assert!(verified_bundle(key.public_key().as_ref(), &bundle).is_err());
        binary[machine_offset] ^= 1;
        let mut bundle = key.sign(&binary).as_ref().to_vec();
        bundle.extend(binary);
        assert!(verified_bundle(key.public_key().as_ref(), &bundle).is_err());
    }
}
