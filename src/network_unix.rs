//! Unix operational interface snapshot. Exclude the owned TUN by index.
//! Do not hash volatile address lifetimes or kernel route counters.
use super::unordered_hash;
use nix::{
    ifaddrs::getifaddrs,
    net::if_::{InterfaceFlags, if_nametoindex},
    sys::socket::SockaddrStorage,
};
use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
};

pub(crate) fn snapshot_excluding(excluded: Option<u64>) -> Option<u64> {
    let interfaces = getifaddrs().ok()?;
    let mut entries = Vec::new();
    for entry in interfaces {
        if !entry
            .flags
            .contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING)
            || entry.flags.contains(InterfaceFlags::IFF_LOOPBACK)
        {
            continue;
        }
        let Some(address) = entry.address.as_ref() else {
            continue;
        };
        let Ok(index) = if_nametoindex(entry.interface_name.as_str()) else {
            continue;
        };
        if index == 0 || excluded == Some(u64::from(index)) {
            continue;
        }
        let mut hash = DefaultHasher::new();
        index.hash(&mut hash);
        entry.interface_name.as_bytes().hash(&mut hash);
        if hash_address(address, entry.netmask.as_ref(), &mut hash) {
            entries.push(hash.finish());
        }
    }
    if entries.is_empty() {
        return None;
    }
    #[cfg(target_os = "linux")]
    entries.extend(default_routes(excluded));
    Some(unordered_hash(entries))
}

// Nix owns the interface records and handles platform-specific sockaddr
// lengths, including shortened macOS netmasks. Only hash matching IP families.
fn hash_address(
    address: &SockaddrStorage,
    netmask: Option<&SockaddrStorage>,
    hash: &mut DefaultHasher,
) -> bool {
    if let Some(address) = address.as_sockaddr_in() {
        libc::AF_INET.hash(hash);
        u32::from_ne_bytes(address.ip().octets()).hash(hash);
        if let Some(mask) = netmask.and_then(SockaddrStorage::as_sockaddr_in) {
            u32::from_ne_bytes(mask.ip().octets()).hash(hash);
        }
    } else if let Some(address) = address.as_sockaddr_in6() {
        libc::AF_INET6.hash(hash);
        address.ip().octets().hash(hash);
        if let Some(mask) = netmask.and_then(SockaddrStorage::as_sockaddr_in6) {
            mask.ip().octets().hash(hash);
        }
    } else {
        return false;
    }
    true
}

#[cfg(target_os = "linux")]
fn default_routes(excluded: Option<u64>) -> Vec<u64> {
    let mut entries = Vec::new();
    for (path, ipv6) in [("/proc/net/route", false), ("/proc/net/ipv6_route", true)] {
        let Ok(contents) = std::fs::read_to_string(path) else {
            continue;
        };
        for line in contents.lines() {
            if let Some((name, value)) = route_identity(line, ipv6) {
                let Ok(index) = if_nametoindex(name) else {
                    continue;
                };
                if index != 0 && excluded != Some(u64::from(index)) && name != "lo" {
                    entries.push(value);
                }
            }
        }
    }
    entries
}

#[cfg(target_os = "linux")]
fn route_identity(line: &str, ipv6: bool) -> Option<(&str, u64)> {
    let fields: Vec<_> = line.split_whitespace().collect();
    let mut hash = DefaultHasher::new();
    ipv6.hash(&mut hash);
    let name = if ipv6 {
        if fields.len() != 10
            || fields[0] != "00000000000000000000000000000000"
            || fields[1] != "00"
        {
            return None;
        }
        // Destination/source prefix, gateway, metric, flags, interface.
        fields[..6].hash(&mut hash);
        fields[8..].hash(&mut hash);
        fields[9]
    } else {
        if fields.len() < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
            return None;
        }
        fields[..4].hash(&mut hash);
        fields[6..8].hash(&mut hash);
        fields[0]
    };
    Some((name, hash.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_is_local_only_and_can_exclude_an_interface() {
        let _ = snapshot_excluding(None);
        let _ = snapshot_excluding(Some(u64::MAX));
    }

    #[test]
    fn address_hash_uses_only_matching_family_netmasks() {
        use std::net::{SocketAddrV4, SocketAddrV6};

        let v4 = SockaddrStorage::from("192.0.2.1:0".parse::<SocketAddrV4>().unwrap());
        let mask4 = SockaddrStorage::from("255.255.255.0:0".parse::<SocketAddrV4>().unwrap());
        let v6 = SockaddrStorage::from("[2001:db8::1]:0".parse::<SocketAddrV6>().unwrap());
        let mask6 =
            SockaddrStorage::from("[ffff:ffff:ffff:ffff::]:0".parse::<SocketAddrV6>().unwrap());
        let fingerprint = |address: &SockaddrStorage, mask: Option<&SockaddrStorage>| {
            let mut hash = DefaultHasher::new();
            assert!(hash_address(address, mask, &mut hash));
            hash.finish()
        };
        assert_eq!(fingerprint(&v4, None), fingerprint(&v4, Some(&mask6)));
        assert_eq!(fingerprint(&v6, None), fingerprint(&v6, Some(&mask4)));
        assert_ne!(fingerprint(&v4, None), fingerprint(&v4, Some(&mask4)));
        assert_ne!(fingerprint(&v6, None), fingerprint(&v6, Some(&mask6)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn default_route_identity_ignores_counters_and_capture_prefixes() {
        let a = "eth0 00000000 0102A8C0 0003 0 0 100 00000000 0 0 0";
        let b = "eth0 00000000 0102A8C0 0003 4 9 100 00000000 0 0 0";
        assert_eq!(route_identity(a, false), route_identity(b, false));
        assert_ne!(
            route_identity(a, false),
            route_identity(&a.replace("0102A8C0", "0202A8C0"), false)
        );
        assert!(route_identity(&a.replace("00000000 0 0 0", "00000080 0 0 0"), false).is_none());
        let a = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000000 00000000 00000003 eth0";
        let b = a.replace("00000400 00000000 00000000", "00000400 00000001 00000002");
        assert_eq!(route_identity(a, true), route_identity(&b, true));
        assert_ne!(
            route_identity(a, true),
            route_identity(&a.replace("00000400", "00000800"), true)
        );
    }
}
