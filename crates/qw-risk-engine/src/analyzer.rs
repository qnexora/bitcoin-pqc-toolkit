use k256::PublicKey as Secp256k1PublicKey;
use k256::schnorr::VerifyingKey as SchnorrVerifyingKey;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use qw_common::error::RiskEngineError;

use crate::fee::{FeeRates, parse_fee_estimates};
use crate::model::{AddressAnalysis, AddressType};

// ── Blockstream API client ──────────────────────────────────────────

/// Configuration for the Blockstream API client.
#[derive(Debug, Clone)]
pub struct BlockstreamConfig {
    /// Base URL (e.g., `https://blockstream.info/api`).
    pub base_url: String,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
    /// Maximum requests per second (rate limiting).
    pub max_requests_per_sec: u32,
    /// Cache TTL in seconds.
    pub cache_ttl_secs: u64,
}

impl Default for BlockstreamConfig {
    fn default() -> Self {
        Self {
            base_url: "https://blockstream.info/api".into(),
            timeout_secs: 30,
            max_requests_per_sec: 5,
            cache_ttl_secs: 3600,
        }
    }
}

/// Entry in the response cache.
struct CacheEntry {
    data: AddressAnalysis,
    expires_at: Instant,
}

/// Bitcoin address analyzer using the Blockstream API.
pub struct AddressAnalyzer {
    config: BlockstreamConfig,
    http: reqwest::Client,
    cache: Mutex<HashMap<String, CacheEntry>>,
    last_request: Mutex<Option<Instant>>,
}

impl AddressAnalyzer {
    /// Create a new analyzer.
    ///
    /// # Errors
    /// Returns `RiskEngineError::DataSource` if the HTTP client cannot be initialized.
    pub fn new(config: BlockstreamConfig) -> Result<Self, RiskEngineError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.timeout_secs))
            .build()
            .map_err(|e| RiskEngineError::DataSource(format!("HTTP client init failed: {e}")))?;

        Ok(Self {
            config,
            http,
            cache: Mutex::new(HashMap::new()),
            last_request: Mutex::new(None),
        })
    }

    /// Analyze a Bitcoin address, returning cached results if available.
    ///
    /// # Errors
    /// Returns `RiskEngineError::Analysis` or `RiskEngineError::DataSource` on failure.
    pub async fn analyze(&self, address: &str) -> Result<AddressAnalysis, RiskEngineError> {
        // Check cache first
        if let Some(cached) = self.get_cached(address) {
            return Ok(cached);
        }

        // Rate limiting
        self.rate_limit().await;

        let analysis = self.fetch_and_analyze(address).await?;

        // Cache the result
        self.set_cached(address, &analysis);

        Ok(analysis)
    }

    /// Fetch current mempool fee-rate tiers from the esplora `/fee-estimates`
    /// endpoint and map them onto Economy / Standard / Priority.
    ///
    /// # Errors
    /// Returns `RiskEngineError::DataSource` on request or parse failure.
    pub async fn fetch_fee_rates(&self) -> Result<FeeRates, RiskEngineError> {
        self.rate_limit().await;

        let url = format!("{}/fee-estimates", self.config.base_url);
        let response = self.http.get(&url).send().await.map_err(|e| {
            RiskEngineError::DataSource(format!("fee-estimates request failed: {e}"))
        })?;

        if !response.status().is_success() {
            return Err(RiskEngineError::DataSource(format!(
                "fee-estimates returned HTTP {}",
                response.status()
            )));
        }

        let estimates: HashMap<String, f64> = response.json().await.map_err(|e| {
            RiskEngineError::DataSource(format!("failed to parse fee-estimates: {e}"))
        })?;

        Ok(parse_fee_estimates(&estimates))
    }

    async fn fetch_and_analyze(&self, address: &str) -> Result<AddressAnalysis, RiskEngineError> {
        let addr_info = self.fetch_address_info(address).await?;
        let address_type = detect_address_type(address);
        let public_key_exposed =
            address_type.exposes_pubkey_at_creation() || addr_info.chain_stats.spent_txo_count > 0;
        let reuse_count = addr_info.chain_stats.tx_count.saturating_sub(1);
        let balance_sats = addr_info
            .chain_stats
            .funded_txo_sum
            .saturating_sub(addr_info.chain_stats.spent_txo_sum);

        // Estimate dormancy from mempool stats (simplified)
        // In production, we'd fetch the latest transaction timestamp
        let dormancy_days = if addr_info.chain_stats.tx_count == 0 {
            0
        } else {
            // Placeholder: would need actual tx timestamp from API
            0
        };

        Ok(AddressAnalysis {
            address: address.to_string(),
            address_type,
            public_key_exposed,
            reuse_count,
            balance_sats,
            dormancy_days,
            tx_count: addr_info.chain_stats.tx_count,
            // DeFi interaction data would come from on-chain contract analysis.
            // For now, defaults to 0 — will be populated when DeFi indexer is integrated.
            defi_interaction_count: 0,
            has_locked_defi_funds: false,
            data_complete: true,
        })
    }

    async fn fetch_address_info(
        &self,
        address: &str,
    ) -> Result<BlockstreamAddressInfo, RiskEngineError> {
        let url = format!("{}/address/{address}", self.config.base_url);
        let response = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| RiskEngineError::DataSource(format!("API request failed: {e}")))?;

        if !response.status().is_success() {
            return Err(RiskEngineError::DataSource(format!(
                "API returned HTTP {}",
                response.status()
            )));
        }

        response
            .json()
            .await
            .map_err(|e| RiskEngineError::DataSource(format!("failed to parse response: {e}")))
    }

    fn get_cached(&self, address: &str) -> Option<AddressAnalysis> {
        let cache = self.cache.lock().ok()?;
        let entry = cache.get(address)?;
        if Instant::now() < entry.expires_at {
            Some(entry.data.clone())
        } else {
            None
        }
    }

    fn set_cached(&self, address: &str, data: &AddressAnalysis) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(
                address.to_string(),
                CacheEntry {
                    data: data.clone(),
                    expires_at: Instant::now() + Duration::from_secs(self.config.cache_ttl_secs),
                },
            );
        }
    }

    async fn rate_limit(&self) {
        let min_interval =
            Duration::from_millis(1000 / u64::from(self.config.max_requests_per_sec));
        let should_wait = {
            let last = self.last_request.lock().ok();
            last.and_then(|l| *l).map(|t| {
                let elapsed = t.elapsed();
                if elapsed < min_interval {
                    min_interval.saturating_sub(elapsed)
                } else {
                    Duration::ZERO
                }
            })
        };

        if let Some(wait) = should_wait {
            if !wait.is_zero() {
                tokio::time::sleep(wait).await;
            }
        }

        if let Ok(mut last) = self.last_request.lock() {
            *last = Some(Instant::now());
        }
    }
}

// ── Blockstream API response types ──────────────────────────────────

#[derive(Deserialize)]
struct BlockstreamAddressInfo {
    chain_stats: ChainStats,
}

#[derive(Deserialize)]
struct ChainStats {
    tx_count: u32,
    funded_txo_sum: u64,
    spent_txo_sum: u64,
    spent_txo_count: u32,
}

// ── Address type detection ──────────────────────────────────────────

/// Detect and strictly validate a Bitcoin address (or raw SEC1 public key hex).
///
/// Enforces full Bech32/Bech32m checksums, `Base58Check` double-SHA256 checksums,
/// witness program lengths, and real secp256k1 curve-point checks (P2TR x-only
/// and raw P2PK keys). Invalid or malformed strings fail closed to
/// [`AddressType::Unknown`].
#[must_use]
pub fn detect_address_type(address: &str) -> AddressType {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return AddressType::Unknown;
    }

    // 1. SegWit Bech32 / Bech32m (bc, tb, bcrt)
    if let Some(ty) = detect_segwit_address(trimmed) {
        return ty;
    }

    // 2. Legacy Base58Check (P2PKH / P2SH mainnet & testnet)
    if let Some(ty) = detect_base58check_address(trimmed) {
        return ty;
    }

    // 3. Raw SEC1 public key hex (33-byte compressed or 65-byte uncompressed/hybrid)
    if trimmed.len() == 66 || trimmed.len() == 130 {
        if let Ok(bytes) = hex::decode(trimmed) {
            if is_valid_sec1_pubkey(&bytes) {
                return AddressType::P2pk;
            }
        }
    }

    AddressType::Unknown
}

fn detect_segwit_address(address: &str) -> Option<AddressType> {
    let (hrp, version, program) = bech32::segwit::decode(address).ok()?;
    let hrp_lower = hrp.as_str().to_ascii_lowercase();
    if !matches!(hrp_lower.as_str(), "bc" | "tb" | "bcrt") {
        return None;
    }
    match (version.to_u8(), program.len()) {
        // P2WPKH shares P2PKH's hash-commitment exposure model in AddressType
        (0, 20) => Some(AddressType::P2pkh),
        (0, 32) => Some(AddressType::P2wsh),
        (1, 32) => {
            if SchnorrVerifyingKey::from_bytes(&program).is_ok() {
                Some(AddressType::P2tr)
            } else {
                Some(AddressType::Unknown)
            }
        }
        (2, 32) => Some(AddressType::P2mr),
        _ => Some(AddressType::Unknown),
    }
}

fn detect_base58check_address(address: &str) -> Option<AddressType> {
    let raw = decode_base58(address)?;
    if raw.len() != 25 {
        return None;
    }
    let payload = &raw[..21];
    let checksum = &raw[21..25];
    let hash1 = Sha256::digest(payload);
    let hash2 = Sha256::digest(hash1);
    if &hash2[..4] != checksum {
        return None;
    }
    match payload[0] {
        0x00 | 0x6F => Some(AddressType::P2pkh),
        0x05 | 0xC4 => Some(AddressType::P2sh),
        _ => None,
    }
}

fn decode_base58(s: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes = Vec::with_capacity(s.len());
    for ch in s.bytes() {
        let mut carry = ALPHABET.iter().position(|&b| b == ch)?;
        for byte in &mut bytes {
            carry += usize::from(*byte) * 58;
            #[allow(clippy::cast_possible_truncation)]
            {
                *byte = (carry & 0xFF) as u8;
            }
            carry >>= 8;
        }
        while carry > 0 {
            #[allow(clippy::cast_possible_truncation)]
            bytes.push((carry & 0xFF) as u8);
            carry >>= 8;
        }
    }
    for ch in s.bytes() {
        if ch == b'1' {
            bytes.push(0);
        } else {
            break;
        }
    }
    bytes.reverse();
    Some(bytes)
}

fn is_valid_sec1_pubkey(bytes: &[u8]) -> bool {
    match bytes.len() {
        33 if matches!(bytes[0], 0x02 | 0x03) => Secp256k1PublicKey::from_sec1_bytes(bytes).is_ok(),
        65 if bytes[0] == 0x04 => Secp256k1PublicKey::from_sec1_bytes(bytes).is_ok(),
        65 if matches!(bytes[0], 0x06 | 0x07) => {
            let y_is_odd = (bytes[64] & 1) == 1;
            let expected_odd = bytes[0] == 0x07;
            if y_is_odd != expected_odd {
                return false;
            }
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..].copy_from_slice(&bytes[1..]);
            Secp256k1PublicKey::from_sec1_bytes(&uncompressed).is_ok()
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Address type detection ───────────────────────────────────────

    #[test]
    fn detect_p2pkh_legacy() {
        assert_eq!(
            detect_address_type("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"),
            AddressType::P2pkh
        );
    }

    #[test]
    fn detect_p2pkh_testnet() {
        assert_eq!(
            detect_address_type("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn"),
            AddressType::P2pkh
        );
    }

    #[test]
    fn detect_p2sh() {
        assert_eq!(
            detect_address_type("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"),
            AddressType::P2sh
        );
    }

    #[test]
    fn detect_p2wpkh() {
        assert_eq!(
            detect_address_type("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
            AddressType::P2pkh // P2WPKH has same quantum risk as P2PKH
        );
    }

    #[test]
    fn detect_p2tr() {
        assert_eq!(
            detect_address_type("bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"),
            AddressType::P2tr
        );
    }

    #[test]
    fn detect_p2mr() {
        assert_eq!(
            detect_address_type("bc1zzmv50jjgxxhww6ve4g5zpewrkjqhr06fyujpm20tuezdlxmfphcqfc80ve"),
            AddressType::P2mr
        );
    }

    #[test]
    fn detect_p2mr_testnet() {
        let valid_tb_p2mr = bech32::segwit::encode(
            bech32::Hrp::parse("tb").unwrap(),
            bech32::Fe32::try_from(2u8).unwrap(),
            &[0x11; 32],
        )
        .unwrap();
        assert_eq!(detect_address_type(&valid_tb_p2mr), AddressType::P2mr);
        // Invalid checksum/truncated testnet P2MR must fail closed to Unknown
        assert_eq!(detect_address_type("tb1zabc123"), AddressType::Unknown);
    }

    #[test]
    fn invalid_checksums_and_off_curve_p2tr_fail_closed_to_unknown() {
        // Malformed Bech32m prefix must not be misclassified as P2TR
        assert_eq!(detect_address_type("bc1pbad"), AddressType::Unknown);
        // Valid Bech32m checksum but off-curve all-zero x-only point
        let off_curve_p2tr = bech32::segwit::encode(
            bech32::Hrp::parse("bc").unwrap(),
            bech32::Fe32::try_from(1u8).unwrap(),
            &[0x00; 32],
        )
        .unwrap();
        assert_eq!(detect_address_type(&off_curve_p2tr), AddressType::Unknown);
        // Corrupted Base58Check checksum (last char changed)
        assert_eq!(
            detect_address_type("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"),
            AddressType::Unknown
        );
        // Off-curve raw 33-byte hex must not be misclassified as P2PK
        let off_curve_pk = format!("02{}", "42".repeat(32));
        assert_eq!(detect_address_type(&off_curve_pk), AddressType::Unknown);
    }

    #[test]
    fn detect_unknown() {
        assert_eq!(detect_address_type("something_weird"), AddressType::Unknown);
    }

    // ── Cache behavior ──────────────────────────────────────────────

    #[test]
    fn cache_stores_and_retrieves() {
        let analyzer = AddressAnalyzer::new(BlockstreamConfig::default()).unwrap();
        let data = AddressAnalysis {
            address: "test_addr".into(),
            address_type: AddressType::P2pkh,
            public_key_exposed: true,
            reuse_count: 5,
            balance_sats: 100_000,
            dormancy_days: 30,
            tx_count: 6,
            defi_interaction_count: 0,
            has_locked_defi_funds: false,
            data_complete: true,
        };

        analyzer.set_cached("test_addr", &data);
        let cached = analyzer.get_cached("test_addr");
        assert!(cached.is_some());
        assert_eq!(cached.unwrap().balance_sats, 100_000);
    }

    #[test]
    fn cache_miss_for_unknown_address() {
        let analyzer = AddressAnalyzer::new(BlockstreamConfig::default()).unwrap();
        assert!(analyzer.get_cached("unknown").is_none());
    }

    #[test]
    fn cache_expires() {
        let config = BlockstreamConfig {
            cache_ttl_secs: 0, // expire immediately
            ..BlockstreamConfig::default()
        };
        let analyzer = AddressAnalyzer::new(config).unwrap();
        let data = AddressAnalysis {
            address: "expire_test".into(),
            address_type: AddressType::P2pkh,
            public_key_exposed: false,
            reuse_count: 0,
            balance_sats: 0,
            dormancy_days: 0,
            tx_count: 0,
            defi_interaction_count: 0,
            has_locked_defi_funds: false,
            data_complete: true,
        };

        analyzer.set_cached("expire_test", &data);
        // TTL=0 means it expires immediately
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert!(analyzer.get_cached("expire_test").is_none());
    }

    // ── Analyzer creation ───────────────────────────────────────────

    #[test]
    fn analyzer_creation() {
        let analyzer = AddressAnalyzer::new(BlockstreamConfig::default());
        assert!(analyzer.is_ok());
    }

    // ── API failure handling ────────────────────────────────────────

    #[tokio::test]
    async fn analyze_unreachable_api_fails() {
        let config = BlockstreamConfig {
            base_url: "http://127.0.0.1:19996".into(),
            timeout_secs: 2,
            max_requests_per_sec: 100,
            cache_ttl_secs: 0,
        };
        let analyzer = AddressAnalyzer::new(config).unwrap();
        let result = analyzer.analyze("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").await;
        assert!(result.is_err());
    }
}
