//! macOS and Windows counters from their native system APIs via sysinfo.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use anyhow::Result;
use sysinfo::{Disks, InterfaceOperationalState, Networks, ProcessRefreshKind, ProcessesToUpdate, System};

use super::virtualization::cpu_hypervisor;
use super::{epoch, pick, totals, Facts, Ifaces, Metrics, Traffic};

pub struct Collector {
    ifaces: Ifaces,
    system: System,
    networks: Networks,
    disks: Disks,
    disk_sampled: Instant,
    boot: String,
    traffic: Traffic,
    virt: &'static str,
}

impl Collector {
    pub fn new(ifaces: Ifaces) -> Result<Self> {
        let mut system = System::new()?;
        system.refresh_cpu_usage();
        system.refresh_memory();
        let host = System::host_name().unwrap_or_default();
        let boot = System::boot_time()?;
        Ok(Self {
            ifaces,
            system,
            networks: Networks::new_with_refreshed_list()?,
            disks: Disks::new_with_refreshed_list()?,
            disk_sampled: Instant::now(),
            boot: format!("{}:{host}:{boot}", std::env::consts::OS),
            traffic: Traffic::default(),
            virt: cpu_hypervisor().unwrap_or_else(machine_type),
        })
    }

    pub fn counted_ifaces(&self) -> Vec<String> {
        let mut names: Vec<_> =
            Self::counted(&self.networks, &self.ifaces).map(|(name, _, _)| name.to_owned()).collect();
        names.sort_unstable();
        names
    }

    fn counted<'a>(networks: &'a Networks, ifaces: &'a Ifaces) -> impl Iterator<Item = (&'a str, u64, u64)> {
        networks.iter().filter_map(|(name, data)| {
            let name = name.to_str()?;
            ifaces
                .counts(name, || {
                    default_interface(name) && data.operational_state() == InterfaceOperationalState::Up
                })
                .then(|| (name, data.total_received(), data.total_transmitted()))
        })
    }

    pub fn capacities(&self) -> [(&'static str, u64); 3] {
        [
            ("mem_total", self.system.total_memory()),
            ("swap_total", self.system.total_swap()),
            ("disk_total", disk_usage(&self.disks).0),
        ]
    }

    pub fn facts(&mut self) -> Facts {
        // The report interval may be an hour. Address changes still need to
        // reach the hub at the facts recheck, and before a reconnect dials.
        self.networks.refresh(true);
        let held = self
            .networks
            .iter()
            .filter(|(name, data)| {
                name.to_str().is_some_and(default_interface)
                    && data.operational_state() == InterfaceOperationalState::Up
            })
            .flat_map(|(_, data)| data.ip_networks().iter().map(|network| network.addr))
            .filter(reportable_address)
            .collect::<Vec<_>>();
        let (ipv4, ipv6) = pick(&held, &[]);
        Facts {
            hostname: System::host_name().unwrap_or_else(|_| "unknown".into()),
            os: System::long_os_version().unwrap_or_else(|_| std::env::consts::OS.into()),
            kernel: System::kernel_version().unwrap_or_default(),
            arch: std::env::consts::ARCH.into(),
            virt: self.virt.into(),
            cpu_name: self.system.cpus().first().map_or_else(String::new, |cpu| cpu.brand().into()),
            cpu_cores: self.system.cpus().len() as u32,
            agent_version: env!("CARGO_PKG_VERSION").into(),
            ipv4,
            ipv6,
        }
    }

    pub fn collect(&mut self) -> Metrics {
        self.system.refresh_cpu_usage();
        self.system.refresh_memory();
        self.system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
        self.networks.refresh(true);
        let now = Instant::now();
        if now.duration_since(self.disk_sampled) >= Duration::from_secs(15) {
            self.disks.refresh(true);
            self.disk_sampled = now;
        }
        let (disk_total, disk_used) = disk_usage(&self.disks);
        let counted: Vec<_> = Self::counted(&self.networks, &self.ifaces).collect();
        let (net_rx_total, net_tx_total) = totals(&counted);
        let boot_id = epoch(&self.boot, counted.iter().map(|(name, ..)| *name));
        let (net_rx, net_tx) = self.traffic.rate(&counted, now);
        let load = System::load_average()
            .map_or([0.0; 3], |load| [load.one as f32, load.five as f32, load.fifteen as f32]);

        Metrics {
            boot_id,
            iface: self.ifaces.spec.clone(),
            uptime: System::uptime().unwrap_or_default(),
            cpu: self.system.global_cpu_usage(),
            load,
            mem_total: self.system.total_memory(),
            mem_used: self.system.used_memory(),
            swap_total: self.system.total_swap(),
            swap_used: self.system.used_swap(),
            disk_total,
            disk_used,
            net_rx_total,
            net_tx_total,
            net_rx,
            net_tx,
            // The existing wire contract requires numbers for these fields.
            tcp: 0,
            udp: 0,
            procs: self.system.processes().len() as u32,
        }
    }
}

#[cfg(target_os = "macos")]
fn machine_type() -> &'static str {
    let sysctl = |key| {
        let result = std::process::Command::new("/usr/sbin/sysctl").args(["-n", key]).output().ok()?;
        result.status.success().then(|| String::from_utf8_lossy(&result.stdout).trim().to_owned())
    };
    let model = sysctl("hw.model").unwrap_or_default();
    mac_type(&model, sysctl("kern.hv_vmm_present").as_deref())
}

#[cfg(target_os = "macos")]
fn mac_type(model: &str, vmm_present: Option<&str>) -> &'static str {
    use super::virtualization::{PHYSICAL, UNKNOWN};
    let model = model.to_ascii_lowercase();
    if vmm_present == Some("1") || model.starts_with("virtualmac") {
        return "vm";
    }
    let apple_model =
        ["macbookpro", "macbookair", "macbook", "macmini", "macpro", "imacpro", "imac", "xserve", "mac"]
            .into_iter()
            .filter_map(|prefix| model.strip_prefix(prefix))
            .any(|suffix| suffix.starts_with(|c: char| c.is_ascii_digit()) && suffix.contains(','));
    if apple_model && vmm_present == Some("0") {
        PHYSICAL
    } else {
        UNKNOWN
    }
}

#[cfg(windows)]
fn machine_type() -> &'static str {
    use std::ptr::null_mut;

    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

    use super::virtualization::pc_type;

    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<_>>();
    let key = wide(r"HARDWARE\DESCRIPTION\System\BIOS");
    let read = |field| {
        let name = wide(field);
        let mut data = [0u16; 256];
        let mut size = std::mem::size_of_val(&data) as u32;
        // RegGetValueW writes at most `size` bytes into the supplied buffer.
        let result = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ,
                null_mut(),
                data.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if result != 0 {
            return String::new();
        }
        String::from_utf16_lossy(data.split(|&unit| unit == 0).next().unwrap_or(&[]))
    };
    let identity =
        ["SystemManufacturer", "SystemProductName", "BaseBoardManufacturer", "BaseBoardProduct"].map(read);
    pc_type(identity.each_ref().map(String::as_str), false)
}

fn reportable_address(ip: &IpAddr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && match ip {
            IpAddr::V4(ip) => !ip.is_link_local(),
            IpAddr::V6(ip) => !ip.is_unicast_link_local() && ip.segments()[..2] != [0x2606, 0x4700],
        }
}

#[cfg(target_os = "macos")]
fn default_interface(name: &str) -> bool {
    !["lo", "anpi", "awdl", "llw", "utun", "bridge", "vmenet", "vmnet", "gif", "stf"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

#[cfg(windows)]
fn default_interface(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    !["loopback", "vethernet", "vmware network adapter", "virtualbox host-only"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

#[cfg(target_os = "macos")]
fn disk_usage(disks: &Disks) -> (u64, u64) {
    use std::path::Path;
    // APFS volumes in a container share capacity. Count the startup data
    // volume once instead of adding the system snapshot and its siblings.
    ["/System/Volumes/Data", "/"]
        .iter()
        .find_map(|mount| disks.iter().find(|disk| disk.mount_point() == Path::new(mount)))
        .map_or((0, 0), |disk| {
            (disk.total_space(), disk.total_space().saturating_sub(disk.available_space()))
        })
}

#[cfg(windows)]
fn disk_usage(disks: &Disks) -> (u64, u64) {
    disks.iter().filter(|disk| !disk.is_removable() && !disk.is_read_only()).fold(
        (0u64, 0u64),
        |(total, used), disk| {
            let capacity = disk.total_space();
            (
                total.saturating_add(capacity),
                used.saturating_add(capacity.saturating_sub(disk.available_space())),
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_model_and_hypervisor_flag_classify_machine_type() {
        assert_eq!(mac_type("Mac18,5", Some("0")), "physical");
        assert_eq!(mac_type("MacBookPro16,1", Some("1")), "vm");
        assert_eq!(mac_type("VirtualMac2,1", None), "vm");
        assert_eq!(mac_type("Mac18,5", None), "unknown");
        assert_eq!(mac_type("", Some("0")), "unknown");
    }

    #[test]
    fn collects_native_host_metrics() {
        let mut collector = Collector::new(Ifaces::default()).unwrap();
        let facts = collector.facts();
        let report = collector.collect();
        assert!(!facts.hostname.is_empty() && !facts.os.is_empty());
        assert!(facts.cpu_cores > 0);
        assert!(report.mem_total > 0 && report.mem_used <= report.mem_total);
        assert!(report.disk_total > 0 && report.disk_used <= report.disk_total);
        assert!(!report.boot_id.is_empty());
        assert!(report.procs > 0);
        assert!((0.0..=100.0).contains(&report.cpu));
    }
}
