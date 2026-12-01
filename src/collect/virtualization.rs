pub(super) const PHYSICAL: &str = "physical";
pub(super) const UNKNOWN: &str = "unknown";

/// The CPUID hypervisor bit is positive evidence of virtualization. A clear
/// bit can also mean that the guest was configured to hide it.
#[cfg(target_arch = "x86_64")]
pub(super) fn cpu_hypervisor() -> Option<&'static str> {
    use std::arch::x86_64::__cpuid;
    if __cpuid(1).ecx >> 31 == 0 {
        return None;
    }
    let leaf = __cpuid(0x4000_0000);
    let mut signature = [0; 12];
    for (bytes, reg) in signature.chunks_mut(4).zip([leaf.ebx, leaf.ecx, leaf.edx]) {
        bytes.copy_from_slice(&reg.to_le_bytes());
    }
    Some(match &signature {
        b"KVMKVMKVM\0\0\0" | b"Linux KVM Hv" => "kvm",
        b"TCGTCGTCGTCG" => "qemu",
        b"Microsoft Hv" => "hyper-v",
        b"VMwareVMware" => "vmware",
        b"VBoxVBoxVBox" => "virtualbox",
        b"XenVMMXenVMM" => "xen",
        b"bhyve bhyve " => "bhyve",
        _ => "vm",
    })
}

#[cfg(not(target_arch = "x86_64"))]
pub(super) fn cpu_hypervisor() -> Option<&'static str> {
    None
}

#[cfg(any(target_os = "linux", windows, test))]
pub(super) fn pc_type(identity: [&str; 4], bios_vm: bool) -> &'static str {
    let identity = identity.map(|part| part.trim().to_ascii_lowercase());
    let [vendor, model, board_vendor, board] = identity.each_ref().map(String::as_str);
    for (marker, kind) in [
        ("kvm", "kvm"),
        ("openstack", "kvm"),
        ("alibaba cloud ecs", "kvm"),
        ("qemu", "qemu"),
        ("vmware", "vmware"),
        ("virtualbox", "virtualbox"),
        ("xen", "xen"),
        ("parallels", "parallels"),
        ("bhyve", "bhyve"),
    ] {
        if identity.iter().any(|part| part.contains(marker)) {
            return kind;
        }
    }
    if vendor.starts_with("microsoft") && model == "virtual machine" {
        return "hyper-v";
    }
    if bios_vm || identity.iter().any(|part| part.contains("virtual machine")) {
        return "vm";
    }
    if vendor == "amazon ec2" {
        // EC2 uses the same manufacturer for guests and its .metal models.
        return match model.split_once('.') {
            Some((_, size)) if size == "metal" || size.starts_with("metal-") => PHYSICAL,
            _ if !model.is_empty() => "kvm",
            _ => UNKNOWN,
        };
    }
    // A board vendor alone can come from generic firmware. Use a concrete
    // system or board model and a recognized hardware vendor.
    let physical_hardware = |vendor: &str, model: &str| {
        let known_vendor = [
            "dell",
            "hewlett",
            "hpe",
            "lenovo",
            "supermicro",
            "super micro",
            "asustek",
            "asus",
            "asrock",
            "gigabyte",
            "micro-star",
            "fujitsu",
            "cisco",
            "inspur",
            "huawei",
            "h3c",
            "acer",
        ]
        .iter()
        .any(|name| vendor.starts_with(name))
            || vendor == "hp";
        known_vendor && model.bytes().any(|byte| byte.is_ascii_digit()) && !model.starts_with("to be filled")
    };
    if physical_hardware(vendor, model)
        || physical_hardware(board_vendor, board)
        || (vendor.starts_with("microsoft") && model.starts_with("surface "))
    {
        PHYSICAL
    } else {
        UNKNOWN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmware_can_identify_physical_hardware_without_guessing_from_missing_data() {
        assert_eq!(pc_type(["Dell Inc.", "PowerEdge R740", "", ""], false), PHYSICAL);
        assert_eq!(pc_type(["", "System Product Name", "ASRock", "B650M Pro RS"], false), PHYSICAL);
        assert_eq!(pc_type(["HPE", "ProLiant DL360 Gen10", "", ""], false), PHYSICAL);
        assert_eq!(pc_type(["Amazon EC2", "m7i.metal-24xl", "", ""], false), PHYSICAL);
        assert_eq!(pc_type(["Amazon EC2", "m7i.24xlarge", "", ""], false), "kvm");
        assert_eq!(pc_type(["", "", "", ""], false), UNKNOWN);
        assert_eq!(pc_type(["ASUS", "System Product Name", "", ""], false), UNKNOWN);
        assert_eq!(pc_type(["Google", "Google Compute Engine", "", ""], false), UNKNOWN);
    }

    #[test]
    fn virtual_firmware_takes_precedence_over_physical_board_strings() {
        assert_eq!(pc_type(["QEMU", "Standard PC", "Dell", "PowerEdge R740"], false), "qemu");
        assert_eq!(pc_type(["Microsoft Corporation", "Virtual Machine", "", ""], false), "hyper-v");
        assert_eq!(pc_type(["Dell Inc.", "PowerEdge R740", "", ""], true), "vm");
        assert_eq!(pc_type(["Amazon EC2", "m7i.metal-24xl", "", ""], true), "vm");
    }
}
