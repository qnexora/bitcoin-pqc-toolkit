use std::fmt;

use serde::{Deserialize, Serialize};

use qw_common::error::ChainError;

use crate::transaction::Utxo;

const MAX_BTC_SUPPLY_SATS: u64 = 2_100_000_000_000_000;

/// Parse a raw JSON token (from `serde_json::value::RawValue`) into exact
/// satoshis without intermediate `f64` rounding.
///
/// Accepts JSON numbers (preserving exact decimal/scientific text such as
/// `1.00000000000000001` or `1e-400` so sub-satoshi values are rejected
/// instead of silently rounded) and JSON strings.
///
/// # Errors
/// Returns an error message describing the invalid amount without echoing
/// non-numeric secret-like payloads.
pub fn parse_raw_json_btc_to_sats(raw_json: &str, context: &str) -> Result<u64, String> {
    let trimmed = raw_json.trim();
    if trimmed.starts_with('"') {
        let s: String = serde_json::from_str(trimmed)
            .map_err(|_| format!("invalid BTC amount string for {context}"))?;
        return parse_btc_decimal_to_sats(&s, context);
    }
    if trimmed.starts_with(|c: char| c.is_ascii_digit() || c == '-') {
        return parse_btc_decimal_to_sats(trimmed, context);
    }
    Err(format!(
        "invalid BTC amount type for {context}: expected decimal number or string"
    ))
}

/// Parse a JSON BTC amount (number or string) into exact satoshis using pure
/// base-10 integer arithmetic (zero floating-point rounding).
///
/// Accepts both fixed-point decimals (`"0.29000000"`, `0.29`) and positive
/// scientific notation emitted by `serde_json::Number` for small amounts
/// (`1e-8`, `3.3e-6`, `5.46e-6`). Rejects negative values, sub-satoshi
/// precision, malformed strings, and amounts exceeding 21M BTC.
///
/// # Errors
/// Returns an error message describing the invalid amount.
pub fn parse_btc_value_to_sats(val: &serde_json::Value, context: &str) -> Result<u64, String> {
    let raw = match val {
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => s.trim().to_string(),
        _ => {
            return Err(format!(
                "invalid BTC amount type for {context}: expected decimal number or string"
            ));
        }
    };
    parse_btc_decimal_to_sats(&raw, context)
}

fn format_safe_amount_for_err(raw: &str) -> String {
    let is_numeric_like = raw.len() <= 32
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+' | b'e' | b'E'));
    if is_numeric_like {
        format!("'{raw}'")
    } else {
        "<redacted-invalid-amount>".to_string()
    }
}

/// Parse a non-negative base-10 BTC decimal string (including scientific
/// notation such as `1e-8` or `5.46e-6`) into exact satoshis.
///
/// # Errors
/// Returns an error message if the input is negative, malformed, has
/// non-zero sub-satoshi digits, or exceeds the 21M BTC supply cap.
pub fn parse_btc_decimal_to_sats(raw: &str, context: &str) -> Result<u64, String> {
    let s = raw.trim();
    let safe_raw = format_safe_amount_for_err(s);
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return Err(format!(
            "invalid BTC amount {safe_raw} for {context}: expected non-negative decimal"
        ));
    }

    let (mantissa, exp) = if let Some(pos) = s.find(['e', 'E']) {
        let m = &s[..pos];
        let e_str = &s[pos + 1..];
        let e = e_str
            .parse::<i32>()
            .map_err(|_| format!("malformed exponent in BTC amount {safe_raw} for {context}"))?;
        (m, e)
    } else {
        (s, 0i32)
    };

    let (whole_str, frac_str, has_dot) = match mantissa.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return Err(format!("malformed BTC amount {safe_raw} for {context}"));
            }
            (w, f, true)
        }
        None => (mantissa, "", false),
    };

    if whole_str.is_empty()
        || (has_dot && frac_str.is_empty())
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("malformed BTC amount {safe_raw} for {context}"));
    }

    let mut digits = String::with_capacity(whole_str.len() + frac_str.len());
    digits.push_str(whole_str);
    digits.push_str(frac_str);
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Ok(0);
    }

    if exp < -30 {
        return Err(format!(
            "sub-satoshi precision in BTC amount {safe_raw} for {context}: at most 8 decimal places allowed"
        ));
    }
    if exp > 30 {
        return Err(format!(
            "amount {safe_raw} BTC exceeds maximum Bitcoin supply for {context}"
        ));
    }

    let frac_len = i32::try_from(frac_str.len())
        .map_err(|_| format!("malformed BTC amount {safe_raw} for {context}"))?;
    let shift = 8i32 + exp - frac_len;

    let sats_str = if shift >= 0 {
        let zeros = usize::try_from(shift).unwrap_or(0);
        if trimmed.len().saturating_add(zeros) > 16 {
            return Err(format!(
                "amount {safe_raw} BTC exceeds maximum Bitcoin supply for {context}"
            ));
        }
        let mut out = String::with_capacity(trimmed.len() + zeros);
        out.push_str(trimmed);
        for _ in 0..zeros {
            out.push('0');
        }
        out
    } else {
        let drop_digits = usize::try_from(-shift).unwrap_or(usize::MAX);
        if drop_digits >= trimmed.len() {
            return Err(format!(
                "sub-satoshi precision in BTC amount {safe_raw} for {context}: at most 8 decimal places allowed"
            ));
        }
        let split = trimmed.len() - drop_digits;
        if !trimmed[split..].bytes().all(|b| b == b'0') {
            return Err(format!(
                "sub-satoshi precision in BTC amount {safe_raw} for {context}: at most 8 decimal places allowed"
            ));
        }
        trimmed[..split].to_string()
    };

    let sats: u64 = sats_str
        .parse()
        .map_err(|_| format!("satoshi overflow for BTC amount {safe_raw} ({context})"))?;

    if sats > MAX_BTC_SUPPLY_SATS {
        return Err(format!(
            "amount {safe_raw} BTC exceeds maximum Bitcoin supply for {context}"
        ));
    }
    Ok(sats)
}

// ── BTQ testnet RPC client ──────────────────────────────────────────

/// Configuration for connecting to a BTQ testnet node.
#[derive(Clone)]
pub struct BtcRpcConfig {
    /// RPC endpoint URL (e.g., `http://localhost:18332`).
    pub url: String,
    /// Optional RPC username for authentication.
    pub username: Option<String>,
    /// Optional RPC password for authentication.
    pub password: Option<String>,
    /// Request timeout in seconds.
    pub timeout_secs: u64,
    /// Maximum number of retry attempts.
    pub max_retries: u32,
}

impl fmt::Debug for BtcRpcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BtcRpcConfig")
            .field("url", &self.url)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<REDACTED>"))
            .field("timeout_secs", &self.timeout_secs)
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

impl BtcRpcConfig {
    /// Create a config for BTQ testnet with defaults.
    #[must_use]
    pub fn btq_testnet(url: &str) -> Self {
        Self {
            url: url.to_string(),
            username: None,
            password: None,
            timeout_secs: 30,
            max_retries: 3,
        }
    }
}

/// JSON-RPC request envelope.
#[derive(Serialize)]
struct RpcRequest<'a> {
    jsonrpc: &'a str,
    id: u64,
    method: &'a str,
    params: serde_json::Value,
}

/// JSON-RPC response envelope.
#[derive(Deserialize)]
struct RpcResponse<T> {
    result: Option<T>,
    error: Option<RpcError>,
    #[allow(dead_code)]
    id: u64,
}

/// JSON-RPC error.
#[derive(Deserialize, Debug)]
struct RpcError {
    code: i32,
    message: String,
}

/// Bitcoin RPC client for BTQ testnet interaction.
pub struct BtcRpcClient {
    config: BtcRpcConfig,
    http: reqwest::Client,
}

impl BtcRpcClient {
    /// Create a new RPC client.
    ///
    /// # Errors
    /// Returns `ChainError::Network` if the HTTP client cannot be initialized.
    pub fn new(config: BtcRpcConfig) -> Result<Self, ChainError> {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(config.timeout_secs))
            .build()
            .map_err(|e| ChainError::Network(format!("HTTP client init failed: {e}")))?;

        Ok(Self { config, http })
    }

    /// Send a JSON-RPC request with retry logic.
    async fn rpc_call<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<T, ChainError> {
        let request = RpcRequest {
            jsonrpc: "2.0",
            id: 1,
            method,
            params,
        };

        let mut last_err = None;

        for attempt in 0..=self.config.max_retries {
            if attempt > 0 {
                // Exponential backoff: 1s, 2s, 4s
                let delay = std::time::Duration::from_secs(1 << (attempt - 1));
                tokio::time::sleep(delay).await;
            }

            let mut req = self.http.post(&self.config.url).json(&request);

            if let (Some(user), Some(pass)) = (&self.config.username, &self.config.password) {
                req = req.basic_auth(user, Some(pass));
            }

            match req.send().await {
                Ok(response) => {
                    if !response.status().is_success() {
                        last_err = Some(ChainError::Rpc(format!(
                            "HTTP {}: {}",
                            response.status(),
                            response.text().await.unwrap_or_default()
                        )));
                        continue;
                    }

                    let rpc_response: RpcResponse<T> = response
                        .json()
                        .await
                        .map_err(|e| ChainError::Rpc(format!("failed to parse response: {e}")))?;

                    if let Some(err) = rpc_response.error {
                        return Err(ChainError::Rpc(format!(
                            "RPC error {}: {}",
                            err.code, err.message
                        )));
                    }

                    return rpc_response
                        .result
                        .ok_or_else(|| ChainError::Rpc("null result".into()));
                }
                Err(e) => {
                    last_err = Some(ChainError::Network(format!(
                        "request failed (attempt {}): {e}",
                        attempt + 1
                    )));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| ChainError::Network("all retries exhausted".into())))
    }

    /// Get the list of UTXOs for an address.
    ///
    /// # Errors
    /// Returns `ChainError::Rpc` on RPC failure.
    pub async fn list_unspent(&self, address: &str) -> Result<Vec<Utxo>, ChainError> {
        #[derive(Deserialize)]
        struct RpcUtxo {
            txid: String,
            vout: u32,
            amount: Box<serde_json::value::RawValue>,
            #[serde(rename = "scriptPubKey")]
            script_pubkey: String,
        }

        let params = serde_json::json!([0, 9_999_999, [address]]);

        let rpc_utxos: Vec<RpcUtxo> = self.rpc_call("listunspent", params).await?;

        rpc_utxos
            .into_iter()
            .map(|u| {
                let script_bytes = hex::decode(&u.script_pubkey)
                    .map_err(|e| ChainError::Rpc(format!("invalid script hex: {e}")))?;
                let outpoint = format!("{}:{}", u.txid, u.vout);
                let sats = parse_raw_json_btc_to_sats(u.amount.get(), &outpoint)
                    .map_err(ChainError::Rpc)?;
                Ok(Utxo {
                    txid: u.txid,
                    vout: u.vout,
                    value: sats,
                    script_pubkey: script_bytes,
                })
            })
            .collect()
    }

    /// Get the balance for an address in satoshis.
    ///
    /// # Errors
    /// Returns `ChainError::Rpc` on RPC failure or satoshi sum overflow.
    pub async fn get_balance(&self, address: &str) -> Result<u64, ChainError> {
        let utxos = self.list_unspent(address).await?;
        utxos.iter().try_fold(0u64, |acc, u| {
            acc.checked_add(u.value)
                .ok_or_else(|| ChainError::Rpc("address balance overflow".into()))
        })
    }

    /// Broadcast a raw transaction hex.
    ///
    /// # Errors
    /// Returns `ChainError::Broadcast` on failure.
    pub async fn broadcast_transaction(&self, raw_tx_hex: &str) -> Result<String, ChainError> {
        let params = serde_json::json!([raw_tx_hex]);
        let txid: String = self
            .rpc_call("sendrawtransaction", params)
            .await
            .map_err(|e| ChainError::Broadcast(format!("broadcast failed: {e}")))?;
        Ok(txid)
    }

    /// Get the confirmation count for a transaction.
    ///
    /// # Errors
    /// Returns `ChainError::Rpc` on failure.
    pub async fn get_transaction_confirmations(&self, txid: &str) -> Result<u32, ChainError> {
        #[derive(Deserialize)]
        struct TxInfo {
            confirmations: Option<u32>,
        }

        let params = serde_json::json!([txid, true]);
        let info: TxInfo = self.rpc_call("getrawtransaction", params).await?;
        Ok(info.confirmations.unwrap_or(0))
    }

    /// Get current block height.
    ///
    /// # Errors
    /// Returns `ChainError::Rpc` on failure.
    pub async fn get_block_count(&self) -> Result<u64, ChainError> {
        self.rpc_call("getblockcount", serde_json::json!([])).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn btq_testnet_config_defaults() {
        let config = BtcRpcConfig::btq_testnet("http://localhost:18332");
        assert_eq!(config.url, "http://localhost:18332");
        assert_eq!(config.timeout_secs, 30);
        assert_eq!(config.max_retries, 3);
        assert!(config.username.is_none());
        assert!(config.password.is_none());
    }

    #[test]
    fn rpc_config_debug_redacts_password() {
        let config = BtcRpcConfig {
            url: "http://localhost:18332".to_string(),
            username: Some("rpcuser".to_string()),
            password: Some("super-secret-rpc-pass".to_string()),
            timeout_secs: 30,
            max_retries: 3,
        };
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("super-secret-rpc-pass"));
        assert!(rendered.contains("<REDACTED>"));
    }

    #[test]
    fn exact_btc_decimal_parser_handles_float_pitfalls_and_small_utxos() {
        // 0.29 * 1e8 in IEEE-754 f64 is 28_999_999.999999996 (truncates to 28_999_999!).
        assert_eq!(
            parse_btc_value_to_sats(&serde_json::json!(0.2900_0000), "tx:0").unwrap(),
            29_000_000
        );
        assert_eq!(
            parse_btc_decimal_to_sats("0.29000000", "tx:0").unwrap(),
            29_000_000
        );
        // Small JSON floats serialized by serde_json in scientific notation.
        assert_eq!(
            parse_btc_value_to_sats(&serde_json::json!(0.0000_0001), "tx:1").unwrap(),
            1
        );
        assert_eq!(
            parse_btc_value_to_sats(&serde_json::json!(0.0000_0330), "tx:2").unwrap(),
            330
        );
        assert_eq!(
            parse_btc_value_to_sats(&serde_json::json!(0.0000_0546), "tx:3").unwrap(),
            546
        );
        assert_eq!(
            parse_btc_value_to_sats(&serde_json::json!(0), "tx:4").unwrap(),
            0
        );
        // Reject negative, sub-satoshi, and > 21M BTC, including extreme JSON raw precision.
        assert!(parse_btc_value_to_sats(&serde_json::json!(-0.0000_0001), "tx:5").is_err());
        assert!(parse_btc_decimal_to_sats("0.000000001", "tx:6").is_err());
        assert!(parse_btc_decimal_to_sats("1e-9", "tx:7").is_err());
        assert!(parse_btc_value_to_sats(&serde_json::json!(21_000_001), "tx:8").is_err());
        assert!(parse_raw_json_btc_to_sats("1.00000000000000001", "tx:9").is_err());
        assert!(parse_raw_json_btc_to_sats("21000000.000000001", "tx:10").is_err());
        assert!(parse_raw_json_btc_to_sats("1e-400", "tx:11").is_err());
        assert!(parse_btc_decimal_to_sats(".5", "tx:11b").is_err());
        assert!(parse_btc_decimal_to_sats("1.", "tx:11c").is_err());
        // Non-numeric secret passed into amount must not be echoed in errors.
        let secret_err = parse_btc_decimal_to_sats(
            "L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1",
            "tx:12",
        )
        .unwrap_err();
        assert!(!secret_err.contains("L4rK1yDtCWekvXuE6oXD9jCYfFNV2cWRpVuPLBcCU2z8TrisoyY1"));
    }

    #[test]
    fn rpc_client_creation() {
        let config = BtcRpcConfig::btq_testnet("http://localhost:18332");
        let client = BtcRpcClient::new(config);
        assert!(client.is_ok());
    }

    #[tokio::test]
    async fn rpc_call_to_unreachable_node_fails() {
        let config = BtcRpcConfig {
            url: "http://127.0.0.1:19999".to_string(), // no node here
            username: None,
            password: None,
            timeout_secs: 2,
            max_retries: 0, // no retries for fast test
        };
        let client = BtcRpcClient::new(config).unwrap();
        let result = client.get_block_count().await;
        assert!(result.is_err());
    }
}
