// Copyright 2026 Pants project contributors (see CONTRIBUTORS.md).
// Licensed under the Apache License, Version 2.0 (see LICENSE).

use crate::{Digest, FINGERPRINT_SIZE, Fingerprint};

unsafe extern "C" {
    fn nabrok_sha256_digest(
        data_ptr: *const u8,
        data_len: usize,
        out_hash_ptr: *mut u8,
        out_hash_len: usize,
    ) -> i32;
    fn nabrok_fingerprint_to_hex(
        hash_bytes_ptr: *const u8,
        hash_bytes_len: usize,
        out_hex_ptr: *mut u8,
        out_hex_len: usize,
    ) -> i32;
    fn nabrok_fingerprint_from_hex(
        hex_bytes_ptr: *const u8,
        hex_bytes_len: usize,
        out_hash_ptr: *mut u8,
        out_hash_len: usize,
    ) -> i32;
    fn nabrok_fingerprint_prefix_hash(
        hash_bytes_ptr: *const u8,
        hash_bytes_len: usize,
        out_prefix_ptr: *mut u64,
        out_prefix_len: usize,
    ) -> i32;
    fn blood_thread_enter() -> i32;
    fn blood_thread_leave();
    fn blood_cdylib_last_trap() -> i32;
}

struct BloodThreadGuard;

impl BloodThreadGuard {
    fn new() -> Self {
        let rc = unsafe { blood_thread_enter() };
        assert_eq!(rc, 0, "blood_thread_enter failed with rc={rc}");
        Self
    }
}

impl Drop for BloodThreadGuard {
    fn drop(&mut self) {
        unsafe { blood_thread_leave() };
    }
}

thread_local! {
    static BLOOD_THREAD: BloodThreadGuard = BloodThreadGuard::new();
}

fn ensure_blood_thread() {
    BLOOD_THREAD.with(|_| {});
}

pub(crate) fn sha256_digest(bytes: &[u8]) -> Fingerprint {
    ensure_blood_thread();
    let mut out = [0_u8; FINGERPRINT_SIZE];
    let rc = unsafe {
        nabrok_sha256_digest(bytes.as_ptr(), bytes.len(), out.as_mut_ptr(), out.len())
    };
    assert_eq!(
        rc,
        0,
        "nabrok_sha256_digest failed: rc={rc}, trap={}",
        unsafe { blood_cdylib_last_trap() }
    );
    Fingerprint(out)
}

pub(crate) fn fingerprint_to_hex(fp: &Fingerprint) -> String {
    ensure_blood_thread();
    let mut out = [0_u8; FINGERPRINT_SIZE * 2];
    let rc = unsafe {
        nabrok_fingerprint_to_hex(fp.0.as_ptr(), fp.0.len(), out.as_mut_ptr(), out.len())
    };
    assert_eq!(
        rc,
        0,
        "nabrok_fingerprint_to_hex failed: rc={rc}, trap={}",
        unsafe { blood_cdylib_last_trap() }
    );
    String::from_utf8(out.to_vec()).expect("nabrok_fingerprint_to_hex returned non-UTF-8")
}

pub(crate) fn fingerprint_from_hex(hex_str: &str) -> Option<Fingerprint> {
    ensure_blood_thread();
    let bytes = hex_str.as_bytes();
    let mut out = [0_u8; FINGERPRINT_SIZE];
    let rc = unsafe {
        nabrok_fingerprint_from_hex(bytes.as_ptr(), bytes.len(), out.as_mut_ptr(), out.len())
    };
    if rc == 0 {
        Some(Fingerprint(out))
    } else {
        assert_eq!(
            unsafe { blood_cdylib_last_trap() },
            0,
            "nabrok_fingerprint_from_hex trapped unexpectedly"
        );
        None
    }
}

pub(crate) fn fingerprint_prefix_hash(fp: &Fingerprint) -> u64 {
    ensure_blood_thread();
    let mut out = [0_u64; 1];
    let rc = unsafe {
        nabrok_fingerprint_prefix_hash(fp.0.as_ptr(), fp.0.len(), out.as_mut_ptr(), out.len())
    };
    assert_eq!(
        rc,
        0,
        "nabrok_fingerprint_prefix_hash failed: rc={rc}, trap={}",
        unsafe { blood_cdylib_last_trap() }
    );
    out[0]
}

pub(crate) fn verify_digest_of_bytes(bytes: &[u8], rust_digest: Digest) {
    let blood_fp = sha256_digest(bytes);
    assert_eq!(
        blood_fp, rust_digest.hash,
        "nabrok shadow mismatch on Digest::of_bytes (len={})",
        bytes.len()
    );
}

pub(crate) fn verify_to_hex(fp: &Fingerprint, rust_hex: &str) {
    let blood_hex = fingerprint_to_hex(fp);
    assert_eq!(
        blood_hex, rust_hex,
        "nabrok shadow mismatch on Fingerprint::to_hex"
    );
}

pub(crate) fn verify_from_hex(hex_str: &str, rust_result: &Result<Fingerprint, String>) {
    let blood_result = fingerprint_from_hex(hex_str);
    match (rust_result, blood_result) {
        (Ok(r), Some(b)) => assert_eq!(
            b, *r,
            "nabrok shadow mismatch on Fingerprint::from_hex_string({hex_str:?})"
        ),
        (Err(_), None) => {}
        (r, b) => panic!(
            "nabrok shadow Result mismatch on Fingerprint::from_hex_string({hex_str:?}): rust={r:?}, blood={b:?}"
        ),
    }
}

pub(crate) fn verify_prefix_hash(fp: &Fingerprint, rust_prefix: u64) {
    let blood_prefix = fingerprint_prefix_hash(fp);
    assert_eq!(
        blood_prefix, rust_prefix,
        "nabrok shadow mismatch on Fingerprint::prefix_hash"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn prng_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.push((x & 0xff) as u8);
        }
        out
    }

    #[test]
    fn shadow_differential_corpus_and_benchmark() {
        let sizes = [0_usize, 1, 3, 4, 31, 32, 55, 56, 63, 64, 65, 127, 128, 1024, 16_384, 65_536];
        for (idx, &size) in sizes.iter().enumerate() {
            let payload = prng_bytes((idx as u64) + 1, size);
            let rust_digest = Digest::of_bytes(&payload);
            let hex = rust_digest.hash.to_hex();
            let parsed = Fingerprint::from_hex_string(&hex).expect("valid hex");
            assert_eq!(parsed, rust_digest.hash);
            let _ = rust_digest.hash.prefix_hash();
        }

        // Micro-benchmark: 200x 16 KiB SHA-256 digests comparing Rust sha2 vs Blood std.crypto.sha256.
        let bench_payload = prng_bytes(42, 16_384);
        let iters = 200_usize;

        let t_rust = Instant::now();
        let mut rust_last = Digest::of_bytes(&[]);
        for _ in 0..iters {
            let mut hasher = sha2::Sha256::new();
            use sha2::Digest as _;
            hasher.update(&bench_payload);
            rust_last = Digest::new(Fingerprint::from_bytes(hasher.finalize()), bench_payload.len());
        }
        let rust_elapsed = t_rust.elapsed();

        let t_blood = Instant::now();
        let mut blood_last = Fingerprint([0_u8; FINGERPRINT_SIZE]);
        for _ in 0..iters {
            blood_last = sha256_digest(&bench_payload);
        }
        let blood_elapsed = t_blood.elapsed();

        assert_eq!(blood_last, rust_last.hash);
        eprintln!(
            "[nabrok-shadow] {iters}x 16KiB SHA-256: rust={rust_elapsed:?}, blood={blood_elapsed:?}"
        );
    }
}
