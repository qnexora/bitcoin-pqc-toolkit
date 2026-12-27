use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::ConfigError;
use crate::types::ChainId;

/// Application-wide configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub chains: ChainsConfig,
    pub risk_engine: RiskEngineConfig,
    pub database: DatabaseConfig,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub jwt_secret: String,
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("jwt_secret", &"<REDACTED>")
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainsConfig {
    pub btc_rpc_url: String,
    pub btc_network: ChainId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskEngineConfig {
    pub blockstream_api_url: String,
    pub cache_ttl_seconds: u64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    /// `PostgreSQL` connection URL (e.g. `postgres://qwallet@localhost:5432/qwallet`).
    /// `None` ⇒ the API runs on the in-memory wallet store (data lost on restart);
    /// the binary logs this loudly at startup.
    pub url: Option<String>,
}

impl fmt::Debug for DatabaseConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseConfig")
            .field("url", &self.url.as_ref().map(|_| "<REDACTED>"))
            .finish()
    }
}

/// A trait for looking up configuration values, enabling testability
/// without mutating process environment variables.
pub trait ConfigSource {
    fn get(&self, key: &str) -> Option<String>;
}

/// Reads configuration values from actual environment variables.
pub struct EnvSource;

impl ConfigSource for EnvSource {
    fn get(&self, key: &str) -> Option<String> {
        std::env::var(key).ok()
    }
}

/// Reads configuration values from an in-memory map (for testing).
impl<S: ::std::hash::BuildHasher> ConfigSource for HashMap<String, String, S> {
    fn get(&self, key: &str) -> Option<String> {
        HashMap::get(self, key).cloned()
    }
}

impl AppConfig {
    /// Load configuration from environment variables.
    ///
    /// # Errors
    /// Returns `ConfigError::Missing` if required environment variables are not set.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_source(&EnvSource)
    }

    /// Load configuration from any `ConfigSource`.
    ///
    /// # Errors
    /// Returns `ConfigError` if required values are missing or invalid.
    pub fn from_source(source: &dyn ConfigSource) -> Result<Self, ConfigError> {
        let get = |key: &str| source.get(key);
        let get_or = |key: &str, default: &str| get(key).unwrap_or_else(|| default.to_string());

        Ok(Self {
            server: ServerConfig {
                host: get_or("QW_HOST", "127.0.0.1"),
                port: get_or("QW_PORT", "8080")
                    .parse()
                    .map_err(|e| ConfigError::Invalid {
                        key: "QW_PORT".into(),
                        reason: format!("{e}"),
                    })?,
                jwt_secret: get("QW_JWT_SECRET")
                    .ok_or_else(|| ConfigError::Missing("QW_JWT_SECRET".into()))?,
            },
            chains: ChainsConfig {
                btc_rpc_url: get_or("QW_BTC_RPC_URL", "http://localhost:18332"),
                btc_network: ChainId::BitcoinQuantumTestnet,
            },
            risk_engine: RiskEngineConfig {
                blockstream_api_url: get_or("QW_BLOCKSTREAM_API", "https://blockstream.info/api"),
                cache_ttl_seconds: get_or("QW_CACHE_TTL", "3600").parse().map_err(|e| {
                    ConfigError::Invalid {
                        key: "QW_CACHE_TTL".into(),
                        reason: format!("{e}"),
                    }
                })?,
            },
            database: DatabaseConfig {
                url: get("QW_DATABASE_URL").filter(|u| !u.trim().is_empty()),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_source(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn config_missing_jwt_secret() {
        let source = make_source(&[]);
        let result = AppConfig::from_source(&source);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ConfigError::Missing(_)));
    }

    #[test]
    fn config_invalid_port() {
        let source = make_source(&[
            ("QW_JWT_SECRET", "test-secret"),
            ("QW_PORT", "not-a-number"),
        ]);
        let result = AppConfig::from_source(&source);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ConfigError::Invalid { .. }));
    }

    #[test]
    fn config_with_defaults() {
        let source = make_source(&[("QW_JWT_SECRET", "test-secret")]);
        let config = AppConfig::from_source(&source).unwrap();
        assert_eq!(config.server.host, "127.0.0.1");
        assert_eq!(config.server.port, 8080);
        assert_eq!(config.risk_engine.cache_ttl_seconds, 3600);
        assert_eq!(config.chains.btc_rpc_url, "http://localhost:18332");
    }

    #[test]
    fn config_custom_values() {
        let source = make_source(&[
            ("QW_JWT_SECRET", "my-secret"),
            ("QW_HOST", "0.0.0.0"),
            ("QW_PORT", "3000"),
            ("QW_BTC_RPC_URL", "http://btq-node:18332"),
            ("QW_CACHE_TTL", "7200"),
        ]);
        let config = AppConfig::from_source(&source).unwrap();
        assert_eq!(config.server.host, "0.0.0.0");
        assert_eq!(config.server.port, 3000);
        assert_eq!(config.server.jwt_secret, "my-secret");
        assert_eq!(config.chains.btc_rpc_url, "http://btq-node:18332");
        assert_eq!(config.risk_engine.cache_ttl_seconds, 7200);
    }

    #[test]
    fn config_database_url_optional() {
        let source = make_source(&[("QW_JWT_SECRET", "test-secret")]);
        let config = AppConfig::from_source(&source).unwrap();
        assert_eq!(config.database.url, None);

        let source = make_source(&[
            ("QW_JWT_SECRET", "test-secret"),
            (
                "QW_DATABASE_URL",
                "postgres://qwallet@localhost:5432/qwallet",
            ),
        ]);
        let config = AppConfig::from_source(&source).unwrap();
        assert_eq!(
            config.database.url.as_deref(),
            Some("postgres://qwallet@localhost:5432/qwallet")
        );

        // Empty / whitespace-only URL is treated as unset.
        let source = make_source(&[("QW_JWT_SECRET", "test-secret"), ("QW_DATABASE_URL", "  ")]);
        let config = AppConfig::from_source(&source).unwrap();
        assert_eq!(config.database.url, None);
    }

    #[test]
    fn config_invalid_cache_ttl() {
        let source = make_source(&[("QW_JWT_SECRET", "test"), ("QW_CACHE_TTL", "not-a-number")]);
        let result = AppConfig::from_source(&source);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), ConfigError::Invalid { .. }));
    }
}
