use serde::{Deserialize, Serialize};

use qw_common::error::ChainError;

use crate::transaction::Utxo;

// ── BTQ testnet RPC client ──────────────────────────────────────────

/// Configuration for connecting to a BTQ testnet node.
#[derive(Debug, Clone)]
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
            amount: f64,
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
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let sats = (u.amount * 100_000_000.0) as u64;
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
    /// Returns `ChainError::Rpc` on RPC failure.
    pub async fn get_balance(&self, address: &str) -> Result<u64, ChainError> {
        let utxos = self.list_unspent(address).await?;
        Ok(utxos.iter().map(|u| u.value).sum())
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
