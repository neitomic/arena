use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};

use crate::{VM_GID, VM_UID};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    pub index: u16,
    pub host_addr: Ipv4Addr,
    pub ns_addr: Ipv4Addr,
    pub host_if: String,
    pub ns_if: String,
}

pub fn slot(index: u16) -> Slot {
    let offset = u32::from(index) * 4;
    let third = ((offset / 256) & 0xff) as u8;
    let host_octet = ((offset % 256) + 1) as u8;
    let ns_octet = ((offset % 256) + 2) as u8;
    Slot {
        index,
        host_addr: Ipv4Addr::new(10, 200, third, host_octet),
        ns_addr: Ipv4Addr::new(10, 200, third, ns_octet),
        host_if: format!("vh{index}"),
        ns_if: format!("vg{index}"),
    }
}

pub fn sandbox_nft(slot: &Slot) -> String {
    format!(
        r#"table ip sandbox {{
  chain prerouting {{
    type nat hook prerouting priority dstnat; policy accept;
    iifname "tap0" ip daddr 10.0.0.1 tcp dport 5000 dnat to 172.16.0.1:5000
    iifname "tap0" ip daddr 10.0.0.1 tcp dport 3128 dnat to 172.16.0.1:3128
    iifname "tap0" ip daddr 10.0.0.1 tcp dport 3141 dnat to 172.16.0.1:3141
    iifname "tap0" ip daddr 10.0.0.1 tcp dport 4873 dnat to 172.16.0.1:4873
    iifname "tap0" ip daddr 10.0.0.1 tcp dport 3000 dnat to 172.16.0.1:3000
    iifname "tap0" ip daddr 10.0.0.1 tcp dport 3080 dnat to 172.16.0.1:3080
    iifname "tap0" ip daddr 10.0.0.1 tcp dport 53 dnat to 172.16.0.1:53
    iifname "tap0" ip daddr 10.0.0.1 udp dport 53 dnat to 172.16.0.1:53
  }}
  chain postrouting {{
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.0.0.0/24 ip daddr 172.16.0.1 snat to {ns}
  }}
  chain input {{
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iifname "lo" accept
  }}
  chain forward {{
    type filter hook forward priority 0; policy drop;
    ip daddr 169.254.169.254 drop
    ct state established,related accept
    iifname "tap0" oifname "{ns_if}" ip daddr 172.16.0.1 tcp dport {{ 53, 5000, 3128, 3141, 4873, 3000, 3080 }} accept
    iifname "tap0" oifname "{ns_if}" ip daddr 172.16.0.1 udp dport 53 accept
    iifname "tap0" meta l4proto tcp reject with tcp reset
    iifname "tap0" reject with icmp type admin-prohibited
  }}
  chain output {{
    type filter hook output priority 0; policy drop;
    ct state established,related accept
    oifname "lo" accept
    oifname "tap0" ip daddr 10.0.0.2 meta l4proto tcp accept
  }}
}}
table ip6 sandbox6 {{
  chain input {{
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
  }}
  chain forward {{
    type filter hook forward priority 0; policy drop;
    iifname "tap0" reject with icmpv6 type admin-prohibited
  }}
  chain output {{
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
  }}
}}
"#,
        ns = slot.ns_addr,
        ns_if = slot.ns_if,
    )
}

pub const HOST_NFT: &str = r#"table ip sandbox_host {
  chain input {
    type filter hook input priority -50; policy accept;
    ip daddr 172.16.0.1 iifname "lo" accept
    ip daddr 172.16.0.1 iifname "vh*" tcp dport { 53, 5000, 3128, 3141, 4873, 3000, 3080 } accept
    ip daddr 172.16.0.1 iifname "vh*" udp dport 53 accept
    ip daddr 172.16.0.1 drop
  }
  chain forward {
    type filter hook forward priority -50; policy accept;
    ip daddr 172.16.0.1 drop
    ip saddr 172.16.0.1 drop
  }
}
"#;

/// Commands run in the guest after snapshot resume.
///
/// The restored virtio NIC stays administratively down, and systemd-networkd
/// remains in "pending" with no network file matched, so `10-eth0.network`
/// never applies. Set the address directly.
pub fn guest_link_script() -> String {
    format!(
        "/bin/ip link set eth0 up && /bin/ip addr replace {} dev eth0 && /bin/ip route replace default via {}",
        crate::build::GUEST_ADDRESS,
        crate::build::GUEST_GATEWAY,
    )
}

pub fn tap_add_args() -> Vec<String> {
    vec![
        "ip".into(),
        "tuntap".into(),
        "add".into(),
        "tap0".into(),
        "mode".into(),
        "tap".into(),
        "user".into(),
        VM_UID.to_string(),
        "group".into(),
        VM_GID.to_string(),
        "vnet_hdr".into(),
    ]
}

pub fn create(sandbox_id: &str, slot: &Slot) -> io::Result<()> {
    run("ip", &["netns", "add", sandbox_id])?;
    let ns = format!("ip netns exec {sandbox_id}");
    let _ = ns;
    // Jailer drops to VM_UID. TUNSETIFF on a root-owned tap returns EPERM
    // without CAP_NET_ADMIN. vnet_hdr matches the flags Firecracker sets.
    let tap_args = tap_add_args();
    let tap_refs: Vec<&str> = tap_args.iter().map(String::as_str).collect();
    ip_ns(sandbox_id, &tap_refs)?;
    ip_ns(
        sandbox_id,
        &["ip", "addr", "add", "10.0.0.1/24", "dev", "tap0"],
    )?;
    ip_ns(sandbox_id, &["ip", "link", "set", "tap0", "up"])?;
    run(
        "ip",
        &[
            "link",
            "add",
            &slot.host_if,
            "type",
            "veth",
            "peer",
            "name",
            &slot.ns_if,
        ],
    )?;
    run("ip", &["link", "set", &slot.ns_if, "netns", sandbox_id])?;
    run(
        "ip",
        &[
            "addr",
            "add",
            &format!("{}/30", slot.host_addr),
            "dev",
            &slot.host_if,
        ],
    )?;
    run("ip", &["link", "set", &slot.host_if, "up"])?;
    ip_ns(
        sandbox_id,
        &[
            "ip",
            "addr",
            "add",
            &format!("{}/30", slot.ns_addr),
            "dev",
            &slot.ns_if,
        ],
    )?;
    ip_ns(sandbox_id, &["ip", "link", "set", &slot.ns_if, "up"])?;
    ip_ns(
        sandbox_id,
        &[
            "ip",
            "route",
            "add",
            "172.16.0.1/32",
            "via",
            &slot.host_addr.to_string(),
        ],
    )?;
    ip_ns(sandbox_id, &["sysctl", "-w", "net.ipv4.ip_forward=1"])?;
    nft_in_ns(sandbox_id, &sandbox_nft(slot))?;
    Ok(())
}

pub fn destroy(sandbox_id: &str, slot: &Slot) -> io::Result<()> {
    let _ = run("ip", &["link", "del", &slot.host_if]);
    run("ip", &["netns", "del", sandbox_id])?;
    Ok(())
}

fn ip_ns(sandbox_id: &str, args: &[&str]) -> io::Result<()> {
    let mut full = vec!["netns", "exec", sandbox_id];
    full.extend_from_slice(args);
    run("ip", &full)
}

fn nft_in_ns(sandbox_id: &str, rules: &str) -> io::Result<()> {
    let mut child = Command::new("ip")
        .args(["netns", "exec", sandbox_id, "nft", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    child
        .stdin
        .as_mut()
        .ok_or_else(|| io::Error::other("nft stdin"))?
        .write_all(rules.as_bytes())?;
    let out = child.wait_with_output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "nft failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )))
    }
}

fn run(bin: &str, args: &[&str]) -> io::Result<()> {
    let out = Command::new(bin)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{bin} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_zero_and_one() {
        let s0 = slot(0);
        assert_eq!(s0.host_addr, Ipv4Addr::new(10, 200, 0, 1));
        assert_eq!(s0.ns_addr, Ipv4Addr::new(10, 200, 0, 2));
        assert_eq!(s0.host_if, "vh0");
        assert_eq!(s0.ns_if, "vg0");
        let s1 = slot(1);
        assert_eq!(s1.host_addr, Ipv4Addr::new(10, 200, 0, 5));
        assert_eq!(s1.ns_addr, Ipv4Addr::new(10, 200, 0, 6));
    }

    #[test]
    fn rules_allow_the_forward_dial_and_snat() {
        let rules = sandbox_nft(&slot(0));
        assert!(rules.contains("snat to 10.200.0.2"));
        assert!(rules.contains("oifname \"tap0\" ip daddr 10.0.0.2 meta l4proto tcp accept"));
        assert!(rules.contains("oifname \"vg0\""));
        assert!(rules.contains("169.254.169.254 drop"));
        assert!(rules.contains("dport 3080"));
        let rules1 = sandbox_nft(&slot(1));
        assert!(rules1.contains("snat to 10.200.0.6"));
        assert!(rules1.contains("oifname \"vg1\""));
        assert!(!rules1.contains("oifname \"vg0\""));
    }

    #[test]
    fn interface_names_fit_ifnamesiz() {
        assert!(slot(19).host_if.len() <= 15);
    }

    #[test]
    fn tap_is_owned_by_the_jail_user() {
        let args = tap_add_args();
        assert!(args.windows(2).any(|w| w == ["user", "11000"]));
        assert!(args.windows(2).any(|w| w == ["group", "11000"]));
        assert!(args.iter().any(|a| a == "vnet_hdr"));
    }

    #[test]
    fn guest_link_script_sets_the_snapshot_address() {
        let script = guest_link_script();
        assert!(script.starts_with("/bin/ip link set eth0 up && "));
        assert!(script.contains("/bin/ip addr replace 10.0.0.2/24 dev eth0"));
        assert!(script.contains("/bin/ip route replace default via 10.0.0.1"));
    }
}
