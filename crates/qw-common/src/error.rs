use thiserror::Error;

/// Top-level error type for `QNexora`.
#[derive(Debug, Error)]
pub enum QwError {
    #[error("Cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("Chain error: {0}")]
    Chain(#[from] ChainError),

    #[error("API error: {0}")]
    Api(#[from] ApiError),

    #[error("Configuration error: {0}")]
    Config(#[from] ConfigError),

    #[error("Risk engine error: {0}")]
    RiskEngine(#[from] RiskEngineError),
}

/// Errors from the cryptographic layer.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("Key generation failed: {0}")]
    KeyGeneration(String),

    #[error("Signing failed: {0}")]
    Signing(String),

    #[error("Verification failed: {0}")]
    Verification(String),

    #[error("Invalid key material: {0}")]
    InvalidKeyMaterial(String),

    #[error("Invalid signature: {0}")]
    InvalidSignature(String),

    #[error("Unsupported algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("Keystore error: {0}")]
    Keystore(String),

    #[error("Password derivation failed: {0}")]
    PasswordDerivation(String),

    #[error("Encryption/decryption failed: {0}")]
    Cipher(String),

    #[error("Algorithm already registered in provider registry: {0}")]
    AlgorithmAlreadyRegistered(String),
}

/// Errors from chain adapters.
#[derive(Debug, Error)]
pub enum ChainError {
    #[error("RPC error: {0}")]
    Rpc(String),

    #[error("Transaction construction failed: {0}")]
    TransactionBuild(String),

    #[error("Transaction broadcast failed: {0}")]
    Broadcast(String),

    #[error("Address error: {0}")]
    Address(String),

    #[error("Insufficient funds: required {required}, available {available}")]
    InsufficientFunds { required: u64, available: u64 },

    #[error("Network error: {0}")]
    Network(String),
}

/// Errors from the API layer.
#[derive(Debug, Error)]
pub enum ApiError {
    #[error("Authentication failed: {0}")]
    Authentication(String),

    #[error("Authorization denied: {0}")]
    Authorization(String),

    #[error("Request validation failed: {0}")]
    Validation(String),

    #[error("Resource not found: {0}")]
    NotFound(String),

    #[error("Rate limit exceeded")]
    RateLimited,

    #[error("Internal server error: {0}")]
    Internal(String),
}

/// Errors from configuration loading.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("Missing configuration: {0}")]
    Missing(String),

    #[error("Invalid configuration value for {key}: {reason}")]
    Invalid { key: String, reason: String },

    #[error("Failed to load config file: {0}")]
    FileLoad(String),
}

/// Errors from the risk scoring engine.
#[derive(Debug, Error)]
pub enum RiskEngineError {
    #[error("Address analysis failed: {0}")]
    Analysis(String),

    #[error("Data source unavailable: {0}")]
    DataSource(String),

    #[error("Scoring model error: {0}")]
    Model(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_messages() {
        let err = CryptoError::KeyGeneration("RNG failure".into());
        assert_eq!(err.to_string(), "Key generation failed: RNG failure");
    }

    #[test]
    fn error_conversion_to_qw_error() {
        let crypto_err = CryptoError::Signing("test".into());
        let qw_err: QwError = crypto_err.into();
        assert!(matches!(qw_err, QwError::Crypto(_)));
    }

    #[test]
    fn chain_error_insufficient_funds_display() {
        let err = ChainError::InsufficientFunds {
            required: 100_000,
            available: 50_000,
        };
        assert_eq!(
            err.to_string(),
            "Insufficient funds: required 100000, available 50000"
        );
    }

    #[test]
    fn all_error_variants_implement_display() {
        let errors: Vec<Box<dyn std::error::Error>> = vec![
            Box::new(CryptoError::KeyGeneration("test".into())),
            Box::new(CryptoError::Signing("test".into())),
            Box::new(CryptoError::Verification("test".into())),
            Box::new(CryptoError::InvalidKeyMaterial("test".into())),
            Box::new(CryptoError::InvalidSignature("test".into())),
            Box::new(CryptoError::UnsupportedAlgorithm("test".into())),
            Box::new(CryptoError::Keystore("test".into())),
            Box::new(CryptoError::PasswordDerivation("test".into())),
            Box::new(CryptoError::Cipher("test".into())),
            Box::new(ChainError::Rpc("test".into())),
            Box::new(ChainError::TransactionBuild("test".into())),
            Box::new(ChainError::Broadcast("test".into())),
            Box::new(ChainError::Address("test".into())),
            Box::new(ChainError::InsufficientFunds {
                required: 1,
                available: 0,
            }),
            Box::new(ChainError::Network("test".into())),
            Box::new(ApiError::Authentication("test".into())),
            Box::new(ApiError::Authorization("test".into())),
            Box::new(ApiError::Validation("test".into())),
            Box::new(ApiError::NotFound("test".into())),
            Box::new(ApiError::RateLimited),
            Box::new(ApiError::Internal("test".into())),
            Box::new(ConfigError::Missing("test".into())),
            Box::new(ConfigError::Invalid {
                key: "k".into(),
                reason: "r".into(),
            }),
            Box::new(ConfigError::FileLoad("test".into())),
            Box::new(RiskEngineError::Analysis("test".into())),
            Box::new(RiskEngineError::DataSource("test".into())),
            Box::new(RiskEngineError::Model("test".into())),
        ];
        for err in &errors {
            assert_ne!(err.to_string(), "");
        }
    }
}
