//! SHA-256 of a file, streamed through Windows' own CNG (bcrypt) provider so
//! large executables are never read into memory at once. Purely local: the
//! digest is what a VirusTotal lookup uses, and only the digest is shown.

use std::io::{self, Read};
use std::path::Path;

use windows::Win32::Security::Cryptography::{
    BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCryptCreateHash, BCryptDestroyHash,
    BCryptFinishHash, BCryptHashData,
};

/// Destroys the hash object however the hashing ends.
struct Hash(BCRYPT_HASH_HANDLE);

impl Drop for Hash {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful BCryptCreateHash and is
        // destroyed exactly once, here.
        let _ = unsafe { BCryptDestroyHash(self.0) };
    }
}

fn check(call: &str, status: windows::Win32::Foundation::NTSTATUS) -> io::Result<()> {
    if status.is_err() {
        return Err(io::Error::other(format!(
            "{call} failed with NTSTATUS {:#010x}",
            status.0 as u32
        )));
    }
    Ok(())
}

/// SHA-256 of everything `reader` yields.
pub fn sha256_reader(mut reader: impl Read) -> io::Result<[u8; 32]> {
    let mut handle = BCRYPT_HASH_HANDLE::default();
    // SAFETY: the SHA-256 pseudo-handle needs no opening; CNG allocates the
    // hash object itself when none is passed; `handle` is writable.
    check("BCryptCreateHash", unsafe {
        BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &mut handle, None, None, 0)
    })?;
    let hash = Hash(handle);
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        // SAFETY: `hash.0` is a live hash object; the slice is initialised.
        check("BCryptHashData", unsafe {
            BCryptHashData(hash.0, &buf[..n], 0)
        })?;
    }
    let mut out = [0u8; 32];
    // SAFETY: `hash.0` is live; SHA-256 output is exactly 32 bytes.
    check("BCryptFinishHash", unsafe {
        BCryptFinishHash(hash.0, &mut out, 0)
    })?;
    Ok(out)
}

/// SHA-256 of the file at `path`.
pub fn sha256_file(path: &Path) -> io::Result<[u8; 32]> {
    sha256_reader(io::BufReader::new(std::fs::File::open(path)?))
}

/// Lowercase hex, as VirusTotal and most tools print digests.
pub fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_sha256_vectors() {
        assert_eq!(
            hex(&sha256_reader(&b"abc"[..]).unwrap()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256_reader(&b""[..]).unwrap()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        // Longer than one read buffer.
        let big = vec![b'a'; 1_000_000];
        assert_eq!(
            hex(&sha256_reader(&big[..]).unwrap()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn hashes_a_file_on_disk() {
        let exe = std::env::current_exe().unwrap();
        let bytes = std::fs::read(&exe).unwrap();
        assert_eq!(
            sha256_file(&exe).unwrap(),
            sha256_reader(&bytes[..]).unwrap()
        );
        assert!(sha256_file(Path::new(r"C:\no\such\file.exe")).is_err());
    }
}
