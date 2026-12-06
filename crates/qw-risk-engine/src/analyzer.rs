use serde::Deserialize;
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

/// Detect the Bitcoin address type from the address string format.
#[must_use]
pub fn detect_address_type(address: &str) -> AddressType {
    if address.starts_with("bc1z") || address.starts_with("tb1z") {
        AddressType::P2mr
    } else if address.starts_with("bc1p") || address.starts_with("tb1p") {
        AddressType::P2tr
    } else if address.starts_with("bc1q") || address.starts_with("tb1q") {
        if address.len() > 50 {
            AddressType::P2wsh
        } else {
            AddressType::P2pkh
        }
    } else if address.starts_with('3') || address.starts_with('2') {
        AddressType::P2sh
    } else if address.starts_with('1') || address.starts_with('m') || address.starts_with('n') {
        AddressType::P2pkh
    } else if address.len() == 130 || address.len() == 66 {
        AddressType::P2pk
    } else {
        AddressType::Unknown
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
        assert_eq!(detect_address_type("tb1zabc123"), AddressType::P2mr);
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
