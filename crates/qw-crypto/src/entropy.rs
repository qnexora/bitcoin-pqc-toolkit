use rand_core::{OsRng, RngCore};

use qw_common::error::CryptoError;

/// Minimum entropy bytes to sample for health check.
const HEALTH_CHECK_SAMPLE_SIZE: usize = 32;

/// Number of independent samples for the health check.
const HEALTH_CHECK_ROUNDS: usize = 4;

/// Validates that the system CSPRNG (`OsRng`) is producing non-degenerate output.
///
/// This is a basic sanity check, NOT a full entropy assessment (which requires
/// statistical test suites like NIST SP 800-22). It catches catastrophic failures:
/// - CSPRNG returning all zeros
/// - CSPRNG returning a stuck/repeated pattern
/// - CSPRNG call failing entirely
///
/// Should be called once at application startup and before any key generation.
///
/// # Errors
///
/// Returns `CryptoError::KeyGeneration` if the entropy source appears unhealthy.
pub fn validate_entropy_source() -> Result<(), CryptoError> {
    let mut samples: Vec<[u8; HEALTH_CHECK_SAMPLE_SIZE]> = Vec::with_capacity(HEALTH_CHECK_ROUNDS);

    for i in 0..HEALTH_CHECK_ROUNDS {
        let mut buf = [0u8; HEALTH_CHECK_SAMPLE_SIZE];
        OsRng
            .try_fill_bytes(&mut buf)
            .map_err(|e| CryptoError::KeyGeneration(format!("CSPRNG read failed: {e}")))?;

        // Check 1: Output must not be all zeros
        if buf.iter().all(|&b| b == 0) {
            return Err(CryptoError::KeyGeneration(format!(
                "CSPRNG returned all zeros on sample {i} — entropy source is broken"
            )));
        }

        // Check 2: Output must not be all the same byte (stuck pattern)
        if buf.iter().all(|&b| b == buf[0]) {
            return Err(CryptoError::KeyGeneration(format!(
                "CSPRNG returned constant byte 0x{:02X} on sample {i} — entropy source is broken",
                buf[0]
            )));
        }

        samples.push(buf);
    }

    // Check 3: Samples must differ from each other (not repeated)
    for i in 1..samples.len() {
        if samples[i] == samples[0] {
            return Err(CryptoError::KeyGeneration(
                "CSPRNG returned identical samples — entropy source is broken".into(),
            ));
        }
    }

    // Check 4: Minimum byte diversity within each sample.
    // A truly random 32-byte sample should have significant byte variety.
    // We require at least 8 distinct byte values (very conservative threshold).
    for (i, sample) in samples.iter().enumerate() {
        let mut seen = [false; 256];
        for &b in sample {
            seen[b as usize] = true;
        }
        let distinct = seen.iter().filter(|&&s| s).count();
        if distinct < 8 {
            return Err(CryptoError::KeyGeneration(format!(
                "CSPRNG sample {i} has only {distinct} distinct byte values — insufficient entropy"
            )));
        }
    }

    Ok(())
}

/// Generate `n` bytes of cryptographically secure randomness.
///
/// Validates entropy source health before returning.
///
/// # Errors
///
/// Returns `CryptoError::KeyGeneration` if the entropy source is unhealthy
/// or if reading random bytes fails.
pub fn secure_random_bytes(n: usize) -> Result<Vec<u8>, CryptoError> {
    // For key-sized outputs, do a health check first
    if n >= 16 {
        validate_entropy_source()?;
    }

    let mut buf = vec![0u8; n];
    OsRng
        .try_fill_bytes(&mut buf)
        .map_err(|e| CryptoError::KeyGeneration(format!("CSPRNG read failed: {e}")))?;

    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_source_is_healthy() {
        validate_entropy_source().expect("system CSPRNG should be healthy in test environment");
    }

    #[test]
    fn secure_random_bytes_returns_correct_length() {
        for len in [0, 1, 16, 32, 64, 256] {
            let bytes = secure_random_bytes(len).unwrap();
            assert_eq!(bytes.len(), len);
        }
    }

    #[test]
    fn secure_random_bytes_are_not_all_zero() {
        let bytes = secure_random_bytes(32).unwrap();
        assert!(
            bytes.iter().any(|&b| b != 0),
            "random bytes should not be all zero"
        );
    }

    #[test]
    fn secure_random_bytes_differ_between_calls() {
        let a = secure_random_bytes(32).unwrap();
        let b = secure_random_bytes(32).unwrap();
        assert_ne!(a, b, "two random samples should differ");
    }

    #[test]
    fn secure_random_bytes_have_sufficient_diversity() {
        let bytes = secure_random_bytes(32).unwrap();
        let mut seen = [false; 256];
        for &b in &bytes {
            seen[b as usize] = true;
        }
        let distinct = seen.iter().filter(|&&s| s).count();
        assert!(
            distinct >= 8,
            "32 random bytes should have at least 8 distinct values, got {distinct}"
        );
    }

    #[test]
    fn validate_entropy_source_multiple_calls_succeed() {
        // Should be consistently healthy
        for _ in 0..10 {
            validate_entropy_source().unwrap();
        }
    }
}
