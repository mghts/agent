use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(target_os = "macos")]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub(super) const TARGET: &str = "aarch64-apple-darwin";
#[cfg(all(target_os = "macos", target_arch = "x86_64"))]
pub(super) const TARGET: &str = "x86_64-apple-darwin";
#[cfg(all(windows, target_arch = "aarch64"))]
pub(super) const TARGET: &str = "aarch64-pc-windows-msvc";
#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) const TARGET: &str = "x86_64-pc-windows-msvc";

pub(super) const PARENT_PIPE_ENV: &str = "MONITOR_AGENT_SUPERVISOR_PIPE";

pub(crate) fn watch_supervisor() -> Result<()> {
    if std::env::var_os(PARENT_PIPE_ENV).is_some() {
        // Task Scheduler can stop the launcher without shutting down its descendants.
        // The launcher never writes to this pipe. EOF means its process has exited.
        std::thread::Builder::new().name("supervisor".into()).spawn(|| {
            let _ = io::stdin().read(&mut [0]);
            std::process::exit(0);
        })?;
    }
    Ok(())
}

pub(super) fn state_directory() -> Result<PathBuf> {
    let directory = std::env::current_exe()?.with_file_name("upgrade");
    let mut builder = fs::DirBuilder::new();
    #[cfg(target_os = "macos")]
    builder.mode(0o700);
    builder.recursive(true).create(&directory)?;
    if !directory.symlink_metadata()?.is_dir() {
        bail!("Agent update state must be a local directory");
    }
    Ok(directory)
}

pub(super) fn recreate_file(options: &mut OpenOptions, path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    options.create_new(true);
    #[cfg(target_os = "macos")]
    options.mode(0o600);
    Ok(())
}

pub(super) struct Executable {
    pub path: PathBuf,
    slot: u8,
}

impl Executable {
    pub(super) fn write(directory: &Path, binary: &[u8], active: Option<&Self>) -> Result<Self> {
        // A running Windows executable cannot reliably be replaced in place.
        // Reuse the other slot while the current worker is still available for rollback.
        let slot = if active.is_some_and(|active| active.slot == 0) { 1 } else { 0 };
        let suffix = std::env::consts::EXE_SUFFIX;
        let path = directory.join(format!("agent-{slot}{suffix}"));
        let mut options = OpenOptions::new();
        options.write(true);
        recreate_file(&mut options, &path)?;
        #[cfg(target_os = "macos")]
        options.mode(0o700);
        let mut executable = options.open(&path).context("opening the inactive Agent executable")?;
        executable.write_all(binary)?;
        executable.sync_all()?;
        Ok(Self { path, slot })
    }
}

#[cfg(target_os = "macos")]
pub(super) fn built_for_host(binary: &[u8]) -> bool {
    let cpu = if cfg!(target_arch = "aarch64") { 0x0100_000cu32 } else { 0x0100_0007 };
    binary.starts_with(&0xfeed_facfu32.to_le_bytes()) && binary.get(4..8) == Some(&cpu.to_le_bytes())
}

#[cfg(windows)]
pub(super) fn built_for_host(binary: &[u8]) -> bool {
    if !binary.starts_with(b"MZ") {
        return false;
    }
    let Some(offset) = binary.get(0x3c..0x40).and_then(|bytes| bytes.try_into().ok()) else {
        return false;
    };
    let Some(header) = binary.get(u32::from_le_bytes(offset) as usize..) else {
        return false;
    };
    let machine = if cfg!(target_arch = "aarch64") { 0xaa64u16 } else { 0x8664 };
    header.starts_with(b"PE\0\0") && header.get(4..6) == Some(&machine.to_le_bytes())
}

#[cfg(test)]
pub(super) fn test_binary() -> Vec<u8> {
    #[cfg(target_os = "macos")]
    {
        let cpu = if cfg!(target_arch = "aarch64") { 0x0100_000cu32 } else { 0x0100_0007 };
        let mut binary = 0xfeed_facfu32.to_le_bytes().to_vec();
        binary.extend(cpu.to_le_bytes());
        binary
    }
    #[cfg(windows)]
    {
        let mut binary = vec![0; 70];
        binary[..2].copy_from_slice(b"MZ");
        binary[0x3c] = 64;
        binary[64..68].copy_from_slice(b"PE\0\0");
        let machine = if cfg!(target_arch = "aarch64") { 0xaa64u16 } else { 0x8664 };
        binary[68..].copy_from_slice(&machine.to_le_bytes());
        binary
    }
}
