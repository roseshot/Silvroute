//! Store authenticated server records separately from editable network settings.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tempfile::Builder;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{LocalAuth, METHODS, Profile, Secret};
use crate::proxy::{Proxy, ProxyList};
use crate::vault::{Envelope, MasterKey};

const CONFIG_FILE: &str = "config.toml";
const MAX_CONFIG_SIZE: u64 = 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    socks_port: u16,
    http_port: u16,
    local_proxy: bool,
    system_proxy: bool,
    start_minimized: bool,
    start_proxy_on_login: bool,
}

#[derive(Serialize)]
struct ProxyRef<'a> {
    id: u64,
    name: &'a str,
    address: &'a str,
    password: &'a str,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    subscription: Option<&'a str>,
}

#[derive(Serialize)]
struct CredentialsRef<'a> {
    selected: Option<u64>,
    local_auth: &'a LocalAuth,
    proxies: Vec<ProxyRef<'a>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Credentials {
    selected: Option<u64>,
    local_auth: LocalAuth,
    proxies: Vec<StoredProxy>,
}

#[derive(Serialize)]
struct ListRef<'a> {
    proxy: Selection,
    routing: &'a crate::routing::Policy,
    dns: &'a crate::dns::Settings,
    tun: &'a crate::tun_ingress::Settings,
    vault: Envelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredList {
    proxy: Selection,
    routing: crate::routing::Policy,
    dns: crate::dns::Settings,
    tun: crate::tun_ingress::Settings,
    vault: Envelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredProxy {
    id: u64,
    name: String,
    address: String,
    password: String,
    method: String,
    subscription: Option<String>,
}

impl Drop for StoredProxy {
    fn drop(&mut self) {
        self.name.zeroize();
        self.address.zeroize();
        self.password.zeroize();
        self.method.zeroize();
        if let Some(source) = &mut self.subscription {
            source.zeroize();
        }
    }
}

fn build_list(
    settings: Selection,
    routing: crate::routing::Policy,
    dns: crate::dns::Settings,
    tun: crate::tun_ingress::Settings,
    credentials: Credentials,
) -> Result<ProxyList, String> {
    let mut list = ProxyList {
        selected: credentials.selected,
        socks_port: settings.socks_port.to_string(),
        http_port: settings.http_port.to_string(),
        local_auth: credentials.local_auth,
        routing,
        dns,
        tun,
        local_proxy: settings.local_proxy,
        system_proxy: settings.system_proxy,
        start_minimized: settings.start_minimized,
        start_proxy_on_login: settings.start_proxy_on_login,
        ..ProxyList::default()
    };
    for mut proxy in credentials.proxies {
        let method = METHODS
            .iter()
            .copied()
            .find(|candidate| *candidate == proxy.method)
            .ok_or("Unsupported saved encryption method.")?;
        list.proxies.push(Proxy {
            id: proxy.id,
            name: std::mem::take(&mut proxy.name),
            subscription: proxy.subscription.take().map(Secret),
            profile: Profile {
                address: std::mem::take(&mut proxy.address),
                password: Secret(std::mem::take(&mut proxy.password)),
                method,
                socks_port: list.socks_port.clone(),
                http_port: list.http_port.clone(),
            },
        });
    }
    list.validate()?;
    Ok(list)
}

fn decode(contents: &str, key: &MasterKey) -> Result<ProxyList, String> {
    // Do not echo parser input, ciphertext, decrypted data or credentials.
    let stored: StoredList =
        toml::from_str(contents).map_err(|_| "Invalid encrypted configuration format.")?;
    let plaintext = crate::vault::open(key, &stored.vault)?;
    let credentials: Credentials =
        serde_json::from_slice(&plaintext).map_err(|_| "Invalid authenticated server records.")?;
    build_list(stored.proxy, stored.routing, stored.dns, stored.tun, credentials)
}

// Explicit stdin-only provisioning for administrators and integration fixtures.
// The persisted loader never accepts this input schema.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisioningSelection {
    selected: Option<u64>,
    socks_port: u16,
    http_port: u16,
    #[serde(default)]
    local_auth: LocalAuth,
    local_proxy: bool,
    system_proxy: bool,
    start_minimized: bool,
    start_proxy_on_login: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProvisioningInput {
    proxy: ProvisioningSelection,
    routing: crate::routing::Policy,
    dns: crate::dns::Settings,
    tun: crate::tun_ingress::Settings,
    proxies: Vec<StoredProxy>,
}

fn decode_provision(contents: &str) -> Result<ProxyList, String> {
    let input: ProvisioningInput =
        toml::from_str(contents).map_err(|_| "Invalid provisioning input.")?;
    let p = input.proxy;
    build_list(
        Selection {
            socks_port: p.socks_port,
            http_port: p.http_port,
            local_proxy: p.local_proxy,
            system_proxy: p.system_proxy,
            start_minimized: p.start_minimized,
            start_proxy_on_login: p.start_proxy_on_login,
        },
        input.routing,
        input.dns,
        input.tun,
        Credentials {
            selected: p.selected,
            local_auth: p.local_auth,
            proxies: input.proxies,
        },
    )
}

pub(crate) fn provision_stdin() -> Result<(), String> {
    let mut contents = Zeroizing::new(Vec::new());
    io::stdin()
        .take(MAX_CONFIG_SIZE + 1)
        .read_to_end(&mut contents)
        .map_err(|_| "Unable to read provisioning input.")?;
    if contents.len() as u64 > MAX_CONFIG_SIZE {
        return Err("Provisioning input exceeds the size limit.".into());
    }
    let input = std::str::from_utf8(&contents).map_err(|_| "Provisioning input must be UTF-8.")?;
    let list = decode_provision(input)?;
    save(&list)
}

fn config_path() -> Result<PathBuf, String> {
    let executable =
        std::env::current_exe().map_err(|_| "Unable to locate the executable directory.")?;
    executable
        .parent()
        .map(|directory| directory.join(CONFIG_FILE))
        .ok_or_else(|| "Unable to locate the executable directory.".into())
}

pub fn save(list: &ProxyList) -> Result<(), String> {
    list.validate()?;
    let path = config_path()?;
    let exists = path.try_exists().map_err(|_| "Unable to inspect configuration.")?;
    let key = crate::vault::master_key(!exists)?;
    save_to(&path, list, &key)
}

fn save_to(path: &Path, list: &ProxyList, key: &MasterKey) -> Result<(), String> {
    list.validate()?;
    // Never silently overwrite a configuration whose key or authentication
    // is invalid. Explicit deletion is the only reset path.
    if let Some(existing) = read_document(path)? {
        decode(&existing, key)?;
    }
    let plaintext = Zeroizing::new(
        serde_json::to_vec(&CredentialsRef {
            selected: list.selected,
            local_auth: &list.local_auth,
            proxies: list.proxies.iter().map(|proxy| ProxyRef {
                id: proxy.id,
                name: &proxy.name,
                address: &proxy.profile.address,
                password: &proxy.profile.password.0,
                method: proxy.profile.method,
                subscription: proxy.subscription.as_ref().map(|url| url.0.as_str()),
            }).collect(),
        }).map_err(|_| "Unable to encode server records.")?,
    );
    let vault = crate::vault::seal(key, &plaintext)?;
    let contents = toml::to_string_pretty(&ListRef {
        proxy: Selection {
            socks_port: crate::config::parse_port(&list.socks_port, "SOCKS5")?,
            http_port: crate::config::parse_port(&list.http_port, "HTTP")?,
            local_proxy: list.local_proxy,
            system_proxy: list.system_proxy,
            start_minimized: list.start_minimized,
            start_proxy_on_login: list.start_proxy_on_login,
        },
        routing: &list.routing,
        dns: &list.dns,
        tun: &list.tun,
        vault,
    }).map_err(|_| "Unable to encode the encrypted configuration.")?;
    if contents.len() as u64 > MAX_CONFIG_SIZE {
        return Err("The configuration exceeds the size limit.".into());
    }
    write_config(path, contents.as_bytes())
        .map_err(|error| format!("Unable to save config.toml beside the executable: {error}"))
}

fn write_config(path: &Path, contents: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing config directory"))?;
    // The temporary file contains only the encrypted configuration.
    let mut temporary = Builder::new()
        .prefix("config.toml.tmp-")
        .tempfile_in(directory)?;
    temporary.write_all(contents)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    Ok(())
}

fn read_document(path: &Path) -> Result<Option<Zeroizing<String>>, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Unable to open config.toml: {error}")),
    };
    let mut contents = Zeroizing::new(Vec::new());
    file.take(MAX_CONFIG_SIZE + 1)
        .read_to_end(&mut contents)
        .map_err(|_| "Unable to read config.toml.")?;
    if contents.len() as u64 > MAX_CONFIG_SIZE {
        return Err("The configuration exceeds the size limit.".into());
    }
    let document = std::str::from_utf8(&contents).map_err(|_| "Configuration must be UTF-8.")?;
    Ok(Some(Zeroizing::new(document.to_owned())))
}

pub fn load() -> Result<Option<ProxyList>, String> {
    let Some(document) = read_document(&config_path()?)? else {
        return Ok(None);
    };
    let key = crate::vault::master_key(false)?;
    decode(&document, &key).map(Some)
}

pub fn delete() -> Result<(), String> {
    delete_from(&config_path()?)
}

fn delete_from(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Unable to delete config.toml: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MasterKey {
        Zeroizing::new([42; 32])
    }

    fn save_to(path: &Path, list: &ProxyList) -> Result<(), String> {
        super::save_to(path, list, &key())
    }

    fn load_from(path: &Path) -> Result<Option<ProxyList>, String> {
        read_document(path)?.map(|doc| decode(&doc, &key())).transpose()
    }

    const EXAMPLE: &str = r#"
[proxy]
selected = 1
socks_port = 1080
http_port = 1081
local_proxy = true
system_proxy = true
start_minimized = true
start_proxy_on_login = true

[tun]
enabled = false

[dns]
enabled = true
port = 1053
direct = "223.5.5.5:53"
remote = "1.1.1.1:53"
direct_ecs = "192.0.2.0/24"
proxy_ecs = "2001:db8::/56"

[routing]
enabled = true
default = "proxy"
direct = ["geosite:cn"]
proxy = []

[routing.adaptive]
enabled = false
allow_direct_unknown = false

[[proxies]]
id = 1
name = "Example"
address = "127.0.0.1:8388"
password = "test-only"
method = "aes-256-gcm"
"#;

    #[test]
    fn round_trip_preserves_routing_and_proxies() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(CONFIG_FILE);
        let mut list = decode_provision(EXAMPLE).unwrap();
        list.http_port = list.socks_port.clone();
        list.local_auth = LocalAuth {
            username: "local-user".into(),
            password: Secret("local-test-only".into()),
        };
        let profile = list.active().unwrap().profile.clone();
        list.add("Second", &profile).unwrap();
        save_to(&path, &list).unwrap();
        let loaded = load_from(&path).unwrap().unwrap();
        assert_eq!(loaded.selected, list.selected);
        assert_eq!(loaded.http_port, loaded.socks_port);
        assert_eq!(loaded.local_auth.username, "local-user");
        assert_eq!(loaded.local_auth.password.0, "local-test-only");
        assert_eq!(loaded.proxies.len(), 2);
        assert_eq!(loaded.active().unwrap().profile.password.0, "test-only");
        assert!(loaded.routing.enabled);
        assert!(!loaded.routing.direct_geoip);
        assert!(loaded.local_proxy);
        assert!(!loaded.tun.enabled);
        assert!(loaded.system_proxy);
        assert!(loaded.start_minimized);
        assert!(loaded.start_proxy_on_login);
        assert!(loaded.dns.enabled);
        assert_eq!(loaded.dns.port, 1053);
        assert_eq!(loaded.dns.direct_ecs, "192.0.2.0/24");
        assert_eq!(loaded.dns.proxy_ecs, "2001:db8::/56");
        assert_eq!(loaded.routing.direct, list.routing.direct);
        list.remove_selected();
        save_to(&path, &list).unwrap();
        assert_eq!(load_from(&path).unwrap().unwrap().proxies.len(), 1);
        delete_from(&path).unwrap();
        assert!(load_from(&path).unwrap().is_none());
    }

    #[test]
    fn all_server_fields_are_encrypted_and_authentication_is_required() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(CONFIG_FILE);
        let mut list = decode_provision(EXAMPLE).unwrap();
        list.proxies[0].subscription = Some(Secret("https://example.invalid/private-token".into()));
        list.local_auth = LocalAuth {
            username: "fixture-user".into(),
            password: Secret("fixture-local-pass".into()),
        };
        save_to(&path, &list).unwrap();
        let first = fs::read_to_string(&path).unwrap();
        for secret in [
            "CI loopback", "Example", "127.0.0.1:8388", "test-only",
            "aes-256-gcm", "private-token", "fixture-user", "fixture-local-pass",
        ] {
            assert!(!first.contains(secret), "Sensitive field on disk");
        }
        assert!(decode(&first, &Zeroizing::new([43; 32])).is_err());
        assert!(decode(EXAMPLE, &key()).is_err());
        save_to(&path, &list).unwrap();
        let second = fs::read_to_string(&path).unwrap();
        assert_ne!(first, second);
        let mut stored: StoredList = toml::from_str(&second).unwrap();
        let original = stored.vault.ciphertext.clone();
        let replacement = if original.starts_with('A') { "B" } else { "A" };
        stored.vault.ciphertext.replace_range(..1, replacement);
        assert!(crate::vault::open(&key(), &stored.vault).is_err());
        let corrupt = second.replace(&original, &stored.vault.ciphertext);
        fs::write(&path, &corrupt).unwrap();
        assert!(load_from(&path).is_err());
        assert!(save_to(&path, &list).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), corrupt);
    }

    #[test]
    fn empty_list_round_trips() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(CONFIG_FILE);
        save_to(&path, &ProxyList::default()).unwrap();
        let loaded = load_from(&path).unwrap().unwrap();
        assert!(loaded.proxies.is_empty());
        assert!(loaded.selected.is_none());
        assert!(!loaded.routing.enabled);
        assert!(loaded.tun.enabled);
        assert!(loaded.tun.automatic);
        assert!(!loaded.local_proxy);
    }

    #[test]
    fn rejects_invalid_selection_and_duplicate_ids() {
        let mut list = decode_provision(EXAMPLE).unwrap();
        list.proxies.push(list.proxies[0].clone());
        assert!(list.validate().is_err());
        list.proxies.pop();
        list.selected = Some(99);
        assert!(list.validate().is_err());
    }

    #[test]
    fn rejects_unknown_fields_and_invalid_toml() {
        assert!(decode_provision("version = 1").is_err());
        assert!(decode_provision("password = [test-only-secret").is_err());
    }

    #[test]
    fn obsolete_fields_and_incomplete_configuration_are_rejected() {
        for obsolete in ["direct_dns", "proxy_dns"] {
            let document = EXAMPLE.replace(
                "allow_direct_unknown = false",
                &format!("allow_direct_unknown = false\n{obsolete} = \"1.1.1.1:53\""),
            );
            assert!(decode_provision(&document).is_err());
        }
        assert!(decode_provision(&EXAMPLE.replace("geosite:cn", "geoip:cn")).is_err());
        assert!(decode_provision(&EXAMPLE.replace("system_proxy = true\n", "")).is_err());
    }

    #[test]
    fn invalid_save_preserves_the_previous_document() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(CONFIG_FILE);
        let mut list = decode_provision(EXAMPLE).unwrap();
        save_to(&path, &list).unwrap();
        let before = fs::read(&path).unwrap();

        list.dns.port = 1080;
        assert!(save_to(&path, &list).is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(load_from(&path).unwrap().unwrap().dns.port, 1053);
    }

    #[test]
    fn oversized_config_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(CONFIG_FILE);
        fs::write(&path, vec![0; MAX_CONFIG_SIZE as usize + 1]).unwrap();
        assert!(load_from(&path).is_err());
    }
}
