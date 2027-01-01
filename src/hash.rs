// amwall — file hashing for the use_hashes parity feature.
// Copyright (C) 2026  amwall contributors. Licensed GPL-3.0-or-later.
//
// File reads use a bounded buffer. Small in-memory inputs use
// BCryptHash directly with the same Windows SHA-256 provider.
//
// Mirrors upstream simplewall's `_r_crypt_getfilehash` shape
// (helper.c:1759) — same algorithm (BCRYPT_SHA256_ALGORITHM),
// same lowercase-hex output format that goes into profile.xml's
// `<item hash="..."/>` attribute.
//
// Returns `None` for paths the file system can't open (typical
// reasons: missing file, no read permission, NT-form path the
// user-mode shell can't resolve). Callers treat `None` as
// "skip this app, don't try to drift-check".

use std::io::{ErrorKind, Read};
use std::path::Path;

#[cfg(windows)]
use windows::Win32::Security::Cryptography::{
    BCRYPT_HASH_HANDLE, BCRYPT_SHA256_ALG_HANDLE, BCryptCreateHash, BCryptDestroyHash,
    BCryptFinishHash, BCryptHash, BCryptHashData,
};

const SHA256_LEN: usize = 32;
const CHUNK_SIZE: usize = 64 * 1024;

struct HashHandle(BCRYPT_HASH_HANDLE);

impl Drop for HashHandle {
    fn drop(&mut self) {
        unsafe { let _ = BCryptDestroyHash(self.0); }
    }
}

/// Compute the SHA-256 of the file at `path` and return the
/// lowercase-hex form (64 chars). Returns `None` if the file
/// can't be opened or read.
pub fn sha256_file(path: &Path) -> Option<String> {
    let mut file = std::fs::File::open(path).ok()?;
    Some(sha256_reader(&mut file)?.0)
}

/// Return the digest and byte count so locked samples can verify their length.
pub(crate) fn sha256_reader(reader: &mut impl Read) -> Option<(String, u32)> {
    let mut raw = BCRYPT_HASH_HANDLE::default();
    if unsafe { BCryptCreateHash(BCRYPT_SHA256_ALG_HANDLE, &mut raw, None, None, 0) }.0 != 0 {
        return None;
    }
    let hash = HashHandle(raw);
    let mut buffer = vec![0; CHUNK_SIZE];
    let mut total = 0u32;
    loop {
        let n = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        };
        total = total.checked_add(n as u32)?;
        if unsafe { BCryptHashData(hash.0, &buffer[..n], 0) }.0 != 0 {
            return None;
        }
    }
    let mut digest = [0u8; SHA256_LEN];
    if unsafe { BCryptFinishHash(hash.0, &mut digest, 0) }.0 != 0 {
        return None;
    }
    Some((hex_lower(&digest), total))
}

/// Hash a slice directly. Pulled out so unit tests can pin the
/// output against a known input without touching the disk.
pub fn sha256_bytes(input: &[u8]) -> Option<String> {
    let mut digest = [0u8; SHA256_LEN];
    let status =
        unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, None, input, &mut digest) };
    // NTSTATUS 0 == STATUS_SUCCESS; non-zero == failure.
    if status.0 != 0 {
        return None;
    }
    Some(hex_lower(&digest))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Empty input has a stable, well-known SHA-256.
    #[test]
    fn sha256_empty_string() {
        let h = sha256_bytes(b"").expect("empty hash");
        assert_eq!(
            h,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    /// "abc" is the canonical SHA-256 test vector from FIPS 180-2.
    #[test]
    fn sha256_abc_test_vector() {
        let h = sha256_bytes(b"abc").expect("abc hash");
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn streamed_digest_matches_one_shot_across_chunk_boundaries() {
        for len in [0, CHUNK_SIZE, 2 * CHUNK_SIZE + 17] {
            let input: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let (digest, count) = sha256_reader(&mut input.as_slice()).unwrap();
            assert_eq!(count as usize, len);
            assert_eq!(digest, sha256_bytes(&input).unwrap());
        }
    }

    #[test]
    fn streamed_digest_continues_short_reads_and_rejects_partial_errors() {
        struct FailedRead;
        impl Read for FailedRead {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(ErrorKind::PermissionDenied.into())
            }
        }
        let mut split = b"a".as_slice().chain(b"bc".as_slice());
        assert_eq!(sha256_reader(&mut split), Some((sha256_bytes(b"abc").unwrap(), 3)));
        assert!(sha256_reader(&mut b"a".as_slice().chain(FailedRead)).is_none());
    }

    #[test]
    fn sha256_file_returns_none_for_missing() {
        let p = std::path::PathBuf::from(
            r"Z:\amwall_definitely_does_not_exist_5d9aa.bin",
        );
        assert!(sha256_file(&p).is_none());
    }
}
