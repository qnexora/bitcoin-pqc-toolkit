use std::collections::HashMap;
use std::sync::Arc;

use qw_common::algorithm::Algorithm;
use qw_common::error::CryptoError;

use crate::provider::CryptoProvider;
use crate::provider::ecdsa::EcdsaProvider;
use crate::provider::ed25519::Ed25519Provider;
use crate::provider::fn_dsa::FnDsaProvider;
use crate::provider::hybrid::HybridProvider;
use crate::provider::ml_dsa::MlDsaProvider;
use crate::provider::slh_dsa::SlhDsaProvider;

/// Runtime registry mapping algorithms to their providers.
pub struct ProviderRegistry {
    providers: HashMap<Algorithm, Arc<dyn CryptoProvider>>,
}

impl ProviderRegistry {
    /// Create an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self {
            providers: HashMap::new(),
        }
    }

    /// Create a registry pre-populated with every algorithm supported by the
    /// crate.
    ///
    /// This is the recommended entry point for production code: it guarantees
    /// Crypto-Agility coverage (classical + post-quantum + hybrid) without
    /// every caller re-wiring the same boilerplate.
    ///
    /// # Errors
    /// Returns `CryptoError` if any constituent provider fails to construct
    /// (e.g. `HybridProvider::new` propagating an entropy check failure).
    pub fn with_defaults() -> Result<Self, CryptoError> {
        let mut registry = Self::new();
        registry.try_register(Arc::new(EcdsaProvider))?;
        registry.try_register(Arc::new(Ed25519Provider))?;
        registry.try_register(Arc::new(MlDsaProvider::new(Algorithm::MlDsa44)?))?;
        registry.try_register(Arc::new(MlDsaProvider::new(Algorithm::MlDsa65)?))?;
        registry.try_register(Arc::new(MlDsaProvider::new(Algorithm::MlDsa87)?))?;
        registry.try_register(Arc::new(FnDsaProvider::new(Algorithm::FnDsa512)?))?;
        registry.try_register(Arc::new(FnDsaProvider::new(Algorithm::FnDsa1024)?))?;
        registry.try_register(Arc::new(SlhDsaProvider::new(Algorithm::SlhDsaSha2128s)?))?;
        registry.try_register(Arc::new(SlhDsaProvider::new(Algorithm::SlhDsaSha2256s)?))?;
        registry.try_register(Arc::new(HybridProvider::new()?))?;
        Ok(registry)
    }

    /// Register a provider for the given algorithm, overwriting any existing
    /// entry. Retained for backwards compatibility with the original API;
    /// new code should prefer [`Self::try_register`].
    pub fn register(&mut self, provider: Arc<dyn CryptoProvider>) {
        self.providers.insert(provider.algorithm(), provider);
    }

    /// Register a provider only if the algorithm is not already present.
    ///
    /// # Errors
    /// Returns `CryptoError::AlgorithmAlreadyRegistered` if a provider for
    /// the same algorithm has already been registered.
    pub fn try_register(&mut self, provider: Arc<dyn CryptoProvider>) -> Result<(), CryptoError> {
        let algo = provider.algorithm();
        if self.providers.contains_key(&algo) {
            return Err(CryptoError::AlgorithmAlreadyRegistered(algo.to_string()));
        }
        self.providers.insert(algo, provider);
        Ok(())
    }

    /// Get the provider for a given algorithm.
    ///
    /// # Errors
    /// Returns `CryptoError::UnsupportedAlgorithm` if no provider is registered.
    pub fn get(&self, algorithm: Algorithm) -> Result<&dyn CryptoProvider, CryptoError> {
        self.providers
            .get(&algorithm)
            .map(AsRef::as_ref)
            .ok_or_else(|| CryptoError::UnsupportedAlgorithm(algorithm.to_string()))
    }

    /// List all registered algorithms.
    #[must_use]
    pub fn supported_algorithms(&self) -> Vec<Algorithm> {
        self.providers.keys().copied().collect()
    }
}

impl Default for ProviderRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::ecdsa::EcdsaProvider;

    #[test]
    fn empty_registry_returns_error() {
        let registry = ProviderRegistry::new();
        let result = registry.get(Algorithm::MlDsa65);
        assert!(result.is_err());
    }

    #[test]
    fn supported_algorithms_empty_on_new() {
        let registry = ProviderRegistry::new();
        assert_eq!(registry.supported_algorithms().len(), 0);
    }

    // ── with_defaults() ─────────────────────────────────────────────

    #[test]
    fn with_defaults_registers_all_algorithms() {
        let registry = ProviderRegistry::with_defaults().expect("defaults should construct");
        let expected = [
            Algorithm::EcdsaSecp256k1,
            Algorithm::Ed25519,
            Algorithm::MlDsa44,
            Algorithm::MlDsa65,
            Algorithm::MlDsa87,
            Algorithm::FnDsa512,
            Algorithm::FnDsa1024,
            Algorithm::SlhDsaSha2128s,
            Algorithm::SlhDsaSha2256s,
            Algorithm::HybridEcdsaMlDsa65,
        ];
        for algo in expected {
            assert!(
                registry.get(algo).is_ok(),
                "with_defaults must register {algo}"
            );
        }
        assert_eq!(registry.supported_algorithms().len(), expected.len());
    }

    #[test]
    fn with_defaults_provides_signing_capable_provider() {
        let registry = ProviderRegistry::with_defaults().unwrap();
        let provider = registry.get(Algorithm::EcdsaSecp256k1).unwrap();
        let kp = provider.generate_keypair().unwrap();
        let sig = provider.sign(&kp.secret_key, b"tdd").unwrap();
        assert!(provider.verify(&kp.public_key, b"tdd", &sig).unwrap());
    }

    // ── try_register() ──────────────────────────────────────────────

    #[test]
    fn try_register_inserts_when_absent() {
        let mut registry = ProviderRegistry::new();
        let result = registry.try_register(Arc::new(EcdsaProvider));
        assert!(result.is_ok());
        assert!(registry.get(Algorithm::EcdsaSecp256k1).is_ok());
    }

    #[test]
    fn try_register_rejects_duplicate() {
        let mut registry = ProviderRegistry::new();
        registry
            .try_register(Arc::new(EcdsaProvider))
            .expect("first register should succeed");
        let err = registry
            .try_register(Arc::new(EcdsaProvider))
            .expect_err("second register must fail");
        match err {
            CryptoError::AlgorithmAlreadyRegistered(s) => {
                assert!(s.contains("ECDSA"), "error must name the algorithm");
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn register_still_overwrites_for_backwards_compat() {
        let mut registry = ProviderRegistry::new();
        registry.register(Arc::new(EcdsaProvider));
        registry.register(Arc::new(EcdsaProvider));
        assert!(registry.get(Algorithm::EcdsaSecp256k1).is_ok());
    }
}
