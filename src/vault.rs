//! Authenticated server records and a separately stored random account key.
//! No hardcoded key, plaintext fallback or custom cryptographic algorithm.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) type MasterKey = Zeroizing<[u8; 32]>;
const FORMAT: &str = "xchacha20-poly1305-v1";
const AAD: &[u8] = b"Silvroute/server-records/xchacha20-poly1305/v1";
const MAX_KEY_FILE: u64 = 16 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Envelope {
    format: String,
    nonce: String,
    pub(crate) ciphertext: String,
}

pub(crate) fn seal(key: &MasterKey, plaintext: &[u8]) -> Result<Envelope, String> {
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| "Invalid master key length.")?;
    let nonce = rand::random::<[u8; 24]>();
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: AAD,
            },
        )
        .map_err(|_| "Unable to encrypt server records.")?;
    Ok(Envelope {
        format: FORMAT.into(),
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(ciphertext),
    })
}

pub(crate) fn open(key: &MasterKey, envelope: &Envelope) -> Result<Zeroizing<Vec<u8>>, String> {
    if envelope.format != FORMAT {
        return Err("Unsupported encrypted server-record format.".into());
    }
    let nonce: [u8; 24] = STANDARD
        .decode(&envelope.nonce)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or("Invalid encrypted server-record nonce.")?;
    let ciphertext = STANDARD
        .decode(&envelope.ciphertext)
        .map_err(|_| "Invalid encrypted server-record payload.")?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|_| "Invalid master key length.")?;
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &ciphertext,
                aad: AAD,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "Server-record authentication failed; check the account key.".into())
}

pub(crate) fn master_key(allow_create: bool) -> Result<MasterKey, String> {
    let directory = account_directory().map_err(|_| "Unable to locate the account key directory.")?;
    load_or_create(&directory, allow_create).map_err(|error| {
        format!("Unable to access the account master key: {error}. No plaintext fallback.")
    })
}

fn load_or_create(directory: &Path, allow_create: bool) -> io::Result<MasterKey> {
    if allow_create {
        create_directory(directory)?;
    }
    check_directory(directory)?;
    let path = directory.join("master.key");
    match read_key(&path) {
        Ok(key) => return Ok(key),
        Err(error) if error.kind() == io::ErrorKind::NotFound && allow_create => {}
        Err(error) => return Err(error),
    }
    let key = Zeroizing::new(rand::random::<[u8; 32]>());
    let encoded = protect(&key)?;
    let mut temp = tempfile::Builder::new()
        .prefix("master-key-")
        .tempfile_in(directory)?;
    temp.write_all(&encoded)?;
    temp.as_file().sync_all()?;
    match temp.persist_noclobber(&path) {
        Ok(_) => read_key(&path),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => read_key(&path),
        Err(error) => Err(error.error),
    }
}

fn read_key(path: &Path) -> io::Result<MasterKey> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    check_key_file(&file)?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_KEY_FILE + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_KEY_FILE {
        return Err(io::Error::other("Master key file exceeds size limit"));
    }
    unprotect(&bytes)
}

#[cfg(unix)]
fn account_directory() -> io::Result<PathBuf> {
    use std::{ffi::CStr, os::unix::ffi::OsStrExt};
    // Use the effective account rather than inherited HOME when elevated.
    // SAFETY: getpwuid_r initializes pwd and result on success; the buffer
    // stays alive while the returned home path is copied.
    unsafe {
        let uid = libc::geteuid();
        let mut pwd = std::mem::zeroed::<libc::passwd>();
        let mut result = std::ptr::null_mut();
        let mut buffer = vec![0u8; 64 * 1024];
        let status = libc::getpwuid_r(uid, &mut pwd, buffer.as_mut_ptr().cast(), buffer.len(), &mut result);
        if status != 0 || result.is_null() || pwd.pw_dir.is_null() {
            return Err(io::Error::other("Effective user home is unavailable"));
        }
        let home = PathBuf::from(std::ffi::OsStr::from_bytes(CStr::from_ptr(pwd.pw_dir).to_bytes()));
        if !home.is_absolute() {
            return Err(io::Error::other("Effective user home is not absolute"));
        }
        Ok(home.join(".silvroute"))
    }
}

#[cfg(unix)]
fn create_directory(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match fs::DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn check_directory(directory: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(directory)?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other("Master key directory must be owned by the effective user and mode 0700"));
    }
    Ok(())
}

#[cfg(unix)]
fn check_key_file(file: &File) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other("Master key file must be owned by the effective user and mode 0600"));
    }
    Ok(())
}

#[cfg(unix)]
fn protect(key: &MasterKey) -> io::Result<Zeroizing<Vec<u8>>> {
    Ok(Zeroizing::new(key.to_vec()))
}

#[cfg(unix)]
fn unprotect(bytes: &[u8]) -> io::Result<MasterKey> {
    let key: [u8; 32] = bytes.try_into().map_err(|_| io::Error::other("Invalid master key length"))?;
    Ok(Zeroizing::new(key))
}

#[cfg(windows)]
fn account_directory() -> io::Result<PathBuf> {
    let path = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::other("LocalAppData is unavailable"))?;
    Ok(path.join("Silvroute"))
}

#[cfg(windows)]
fn create_directory(directory: &Path) -> io::Result<()> {
    fs::create_dir_all(directory)
}

#[cfg(windows)]
fn check_directory(directory: &Path) -> io::Result<()> {
    if !fs::symlink_metadata(directory)?.is_dir() {
        return Err(io::Error::other("Invalid account key directory"));
    }
    Ok(())
}

#[cfg(windows)]
fn check_key_file(file: &File) -> io::Result<()> {
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("Invalid account key file"));
    }
    Ok(())
}

#[cfg(windows)]
fn protect(key: &MasterKey) -> io::Result<Zeroizing<Vec<u8>>> {
    dpapi(&key[..], true)
}

#[cfg(windows)]
fn unprotect(bytes: &[u8]) -> io::Result<MasterKey> {
    let plaintext = dpapi(bytes, false)?;
    let key: [u8; 32] = plaintext.as_slice().try_into().map_err(|_| io::Error::other("Invalid master key length"))?;
    Ok(Zeroizing::new(key))
}

#[cfg(windows)]
fn dpapi(bytes: &[u8], protect: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(bytes.len()).map_err(io::Error::other)?,
        pbData: bytes.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
    // SAFETY: input and output are valid for the call. DPAPI owns the
    // output allocation until LocalFree. No machine-wide flag or UI prompt.
    unsafe {
        let success = if protect {
            CryptProtectData(&input, null(), null(), null_mut(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        } else {
            CryptUnprotectData(&input, null_mut(), null(), null_mut(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        if output.pbData.is_null() {
            return Err(io::Error::other("DPAPI returned no key data"));
        }
        let data = std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize);
        let result = Zeroizing::new(data.to_vec());
        zeroize::Zeroize::zeroize(data);
        let _ = LocalFree(output.pbData.cast());
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_envelope_round_trips_and_rejects_wrong_key_or_nonce() {
        let key = Zeroizing::new([42; 32]);
        let envelope = seal(&key, b"server records").unwrap();
        assert_eq!(&open(&key, &envelope).unwrap()[..], b"server records");
        assert!(open(&Zeroizing::new([41; 32]), &envelope).is_err());
        let mut changed = envelope;
        changed.nonce = STANDARD.encode([0; 24]);
        assert!(open(&key, &changed).is_err());
    }

    #[test]
    fn account_key_creation_is_explicit_and_reuses_existing_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        assert!(load_or_create(&path, false).is_err());
        let key = load_or_create(&path, true).unwrap();
        assert_eq!(&key[..], &load_or_create(&path, false).unwrap()[..]);
        assert_eq!(&key[..], &load_or_create(&path, true).unwrap()[..]);
        #[cfg(windows)]
        assert_ne!(&key[..], &fs::read(path.join("master.key")).unwrap()[..]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path.join("master.key"), fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_or_create(&path, true).is_err());
        }
    }
}
