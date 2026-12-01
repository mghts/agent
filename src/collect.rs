//! Metric and identity fields shared by the platform collectors.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", windows))]
mod native;
mod virtualization;

#[cfg(target_os = "linux")]
pub use linux::{warn_about_mounts, Collector};
#[cfg(any(target_os = "macos", windows))]
pub use native::Collector;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Instant;

use serde::Serialize;

#[derive(Serialize, PartialEq)]
pub struct Facts {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub virt: String,
    pub cpu_name: String,
    pub cpu_cores: u32,
    pub agent_version: String,
    /// The host's own addresses, public ones first; see [`pick`]. The hub sees
    /// only the family the agent connected over.
    pub ipv4: String,
    pub ipv6: String,
}

#[derive(Serialize)]
pub struct Metrics {
    /// Names the span over which `net_rx_total` and `net_tx_total` readings
    /// are comparable. The hub only tests it for equality, and a change makes
    /// it re-baseline rather than book the difference. It is the kernel's boot
    /// id, which changes when the counters restart at zero, then `/` and a
    /// digest of the interfaces summed: an interface joining the sum within one
    /// boot -- a reclassified device, a changed `--iface` -- would otherwise
    /// have its lifetime bytes booked as traffic.
    pub boot_id: String,
    /// The `--iface` this agent runs with, empty for the default rules. Shown
    /// by the panel, which reinstalls with it.
    pub iface: String,
    pub uptime: u64,
    #[serde(serialize_with = "hundredths")]
    pub cpu: f32,
    #[serde(serialize_with = "hundredths_each")]
    pub load: [f32; 3],
    pub mem_total: u64,
    pub mem_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub disk_total: u64,
    pub disk_used: u64,
    /// The counted interfaces' lifetime byte counters, summed. The hub
    /// accumulates these; the agent stores nothing and does not attempt to
    /// survive a reboot.
    pub net_rx_total: u64,
    pub net_tx_total: u64,
    pub net_rx: u64,
    pub net_tx: u64,
    pub tcp: u32,
    pub udp: u32,
    pub procs: u32,
}

/// Two decimal places on the wire: what the themes show for the load averages,
/// one more than they show for CPU. Unrounded, an `f32` widened to `f64` prints
/// as `0.15000000596046448`: the CPU figure and the three load averages would
/// take 93 bytes of a 471-byte report.
fn hundredths<S: serde::Serializer>(value: &f32, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_f64(round2(*value))
}

fn hundredths_each<S: serde::Serializer>(values: &[f32; 3], s: S) -> Result<S::Ok, S::Error> {
    values.map(round2).serialize(s)
}

fn round2(value: f32) -> f64 {
    (f64::from(value) * 100.0).round() / 100.0
}

/// The traffic filter set by `--iface`: full interface names separated by
/// commas.
///
/// A plain entry makes the list the whole answer: nothing unlisted is counted.
/// Only the machine's owner knows which port faces the provider on a router,
/// where a forwarded byte crosses two real NICs, or whether a Proxmox host's
/// `vmbr0` alone should count. A listed name is counted whatever the built-in
/// rules say, since that is how `vmbr0` or `pppoe-wan` is chosen. An entry
/// starting with `-` removes that interface from what is counted otherwise,
/// which one batch command can apply across machines whose other NICs are named
/// differently. Exclusions win over inclusions.
#[derive(Default)]
pub struct Ifaces {
    spec: String,
    only: Vec<String>,
    skip: Vec<String>,
}

impl Ifaces {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let entries: Vec<&str> = spec.split(',').map(str::trim).filter(|e| !e.is_empty()).collect();
        let mut ifaces = Self { spec: entries.join(","), ..Self::default() };
        for entry in entries {
            let (list, name) = match entry.strip_prefix('-') {
                Some(name) => (&mut ifaces.skip, name),
                None => (&mut ifaces.only, entry),
            };
            // Windows adapter aliases can contain spaces, such as "Wi-Fi 2".
            if name.is_empty()
                || name.starts_with('-')
                || name.contains(char::is_control)
                || (!cfg!(windows) && name.contains(char::is_whitespace))
            {
                return Err(format!(
                    "--iface: {entry:?} is not an interface name; give full names separated by commas"
                ));
            }
            list.push(name.to_owned());
        }
        Ok(ifaces)
    }

    fn counts(&self, name: &str, default: impl FnOnce() -> bool) -> bool {
        if self.skip.iter().any(|n| n == name) {
            return false;
        }
        if !self.only.is_empty() {
            return self.only.iter().any(|n| n == name);
        }
        default()
    }
}

/// See [`Metrics::boot_id`]. The names are sorted, since /proc/net/dev lists a
/// recreated interface in a new position without the set having changed, and
/// hashed with FNV-1a, whose output no Rust release can alter.
///
/// ponytail: every change of the set costs the hub one interval on every
/// interface, including a freshly created one, whose counter starts at zero and
/// would have added correctly. Where counted interfaces come and go -- pods under
/// names no rule knows, pppN on a VPN server -- each event loses one interval.
/// Per-interface counters in the report, summed by the hub, would remove the
/// loss; an offset kept here would not, as it dies with the process and takes the
/// traffic of the downtime with it.
fn epoch<'a>(boot_id: &str, names: impl Iterator<Item = &'a str>) -> String {
    let mut names: Vec<&str> = names.collect();
    names.sort_unstable();
    // A newline cannot occur in an interface name, so no two sets join alike.
    let digest = names
        .join("\n")
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
    format!("{boot_id}/{digest:016x}")
}

/// A public address before any other, then a stable v6 before a transient
/// one; ties keep the kernel's order. Taking the first address instead would
/// report a ULA or a proxy's TUN address whenever its interface is listed
/// ahead of the one holding the public address: an LXC guest with a ULA on
/// eth0 and its public /128 on eth1 would report the ULA.
fn pick(held: &[IpAddr], transient: &[Ipv6Addr]) -> (String, String) {
    let best = |v6: bool| {
        held.iter()
            .filter(|ip| ip.is_ipv6() == v6)
            .min_by_key(|ip| (!is_public(**ip), matches!(ip, IpAddr::V6(a) if transient.contains(a))))
            .map_or_else(String::new, ToString::to_string)
    };
    (best(false), best(true))
}

/// Globally routable. Excluded on the v4 side: RFC 1918, CGNAT (100.64/10),
/// loopback, link-local, 0/8, 192.0.0/24 (where 464XLAT places its CLAT),
/// 198.18/15 (the fake-IP range TUN-mode proxies such as Clash assign to
/// themselves), multicast and reserved. On the v6 side only 2000::/3 counts,
/// which leaves out ULA (fc00::/7), link-local and loopback.
///
/// The hub applies the same ranges to the addresses this agent reports; the two
/// lists are to be changed together.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || a == 0
                || a >= 224
                || (a == 100 && b & 0xc0 == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && b & 0xfe == 18))
        }
        IpAddr::V6(v6) => v6.segments()[0] & 0xe000 == 0x2000,
    }
}

/// Sums the kernel's lifetime byte counters of the counted interfaces, one
/// count per byte on the wire.
fn totals(counted: &[(&str, u64, u64)]) -> (u64, u64) {
    counted.iter().fold((0, 0), |(rx, tx), (_, r, t)| (rx.saturating_add(*r), tx.saturating_add(*t)))
}

#[derive(Default)]
struct Traffic {
    prev_net_at: Option<Instant>,
    prev_net: HashMap<String, (u64, u64)>,
}

impl Traffic {
    /// Per interface, over those in both samples: one joining brings a lifetime
    /// counter that is not this interval's traffic, and one whose counter
    /// restarted moved backwards. Either would otherwise read as a burst in the
    /// history. Kept in memory only.
    fn rate(&mut self, counted: &[(&str, u64, u64)], now: Instant) -> (u64, u64) {
        let rate = match self.prev_net_at {
            Some(t) => {
                let secs = now.saturating_duration_since(t).as_secs_f64();
                let (rx, tx) = counted
                    .iter()
                    .filter_map(|(name, rx, tx)| {
                        let (prx, ptx) = self.prev_net.get(*name)?;
                        Some((rx.saturating_sub(*prx), tx.saturating_sub(*ptx)))
                    })
                    .fold((0u64, 0u64), |(a, b), (r, t)| (a.saturating_add(r), b.saturating_add(t)));
                if secs <= 0.0 {
                    (0, 0)
                } else {
                    ((rx as f64 / secs) as u64, (tx as f64 / secs) as u64)
                }
            }
            None => (0, 0),
        };
        self.prev_net_at = Some(now);
        self.prev_net = counted.iter().map(|(n, r, t)| ((*n).to_owned(), (*r, *t))).collect();
        rate
    }
}
