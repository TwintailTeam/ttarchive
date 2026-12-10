#![cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]

use std::sync::OnceLock;

pub(crate) fn aes() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let found = is_x86_feature_detected!("aes") && is_x86_feature_detected!("sse2");
        #[cfg(target_arch = "aarch64")]
        let found = std::arch::is_aarch64_feature_detected!("aes") && std::arch::is_aarch64_feature_detected!("neon");

        found
    })
}

pub(crate) fn clmul() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let found = is_x86_feature_detected!("pclmulqdq") && is_x86_feature_detected!("sse2");
        #[cfg(target_arch = "aarch64")]
        let found = std::arch::is_aarch64_feature_detected!("pmull") && std::arch::is_aarch64_feature_detected!("neon");

        found
    })
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn crc() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| std::arch::is_aarch64_feature_detected!("crc"))
}

#[cfg(all(any(target_arch = "x86", target_arch = "x86_64"), target_feature = "sse2"))]
pub(crate) fn shuffle() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| is_x86_feature_detected!("ssse3"))
}

pub(crate) fn sha512() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let found = is_x86_feature_detected!("sha512") && is_x86_feature_detected!("avx");
        #[cfg(target_arch = "aarch64")]
        let found = std::arch::is_aarch64_feature_detected!("sha3") && std::arch::is_aarch64_feature_detected!("neon");

        found
    })
}

pub(crate) fn sha2() -> bool {
    static READY: OnceLock<bool> = OnceLock::new();
    *READY.get_or_init(|| {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        let found = is_x86_feature_detected!("sha") && is_x86_feature_detected!("sse2") && is_x86_feature_detected!("ssse3") && is_x86_feature_detected!("sse4.1");
        #[cfg(target_arch = "aarch64")]
        let found = std::arch::is_aarch64_feature_detected!("sha2") && std::arch::is_aarch64_feature_detected!("neon");

        found
    })
}
