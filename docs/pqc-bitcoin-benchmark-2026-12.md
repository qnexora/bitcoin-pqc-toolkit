# Bitcoin Post-Quantum Signature & Migration Cost Benchmark

- Engine: QNexora `qw-crypto` (pure Rust, audited crate bindings: `k256`, `fips204`, `fips205`, `fn-dsa`)
- Transaction model: 1-in-2-out SegWit v2 / BIP-360 Draft v0.12.1 depth-1 P2MR (`base = 137 B`, `control_block = 33 B`, SegWit 1/4 witness discount)
- Iterations: 20 (fast schemes) / 3 (SLH-DSA-s hash schemes)

## 1. Cryptographic Sizes & Local Latency

| Scheme | Standard | Family | PubKey (B) | Sig (B) | Keygen (ms) | Sign (ms) | Verify (ms) |
|---|---|---|---:|---:|---:|---:|---:|
| BIP-340 Schnorr (baseline) | BIP-340 / BIP-360 v0.12.1 | Classic ECC | 32 | 64 | 0.277 | 0.922 | 0.212 |
| ECDSA secp256k1 (baseline) | Legacy BTC | Classic ECC | 33 | 64 | 0.114 | 0.204 | 0.145 |
| ML-DSA-44 | NIST FIPS 204 (L2) | Lattice | 1312 | 2420 | 0.324 | 0.581 | 0.115 |
| ML-DSA-65 | NIST FIPS 204 (L3) | Lattice | 1952 | 3309 | 0.343 | 0.831 | 0.182 |
| ML-DSA-87 | NIST FIPS 204 (L5) | Lattice | 2592 | 4627 | 0.498 | 0.834 | 0.291 |
| FN-DSA-512 (Falcon) | NIST FIPS 206 draft (L1) | NTRU Lattice | 897 | 666 | 3.706 | 0.258 | 0.017 |
| FN-DSA-1024 (Falcon) | NIST FIPS 206 draft (L5) | NTRU Lattice | 1793 | 1280 | 14.210 | 0.484 | 0.035 |
| SLH-DSA-SHA2-128s | NIST FIPS 205 (L1) | Hash-Based | 32 | 7856 | 156.590 | 1350.957 | 1.212 |
| SLH-DSA-SHA2-256s | NIST FIPS 205 (L5) | Hash-Based | 64 | 29792 | 151.436 | 1978.191 | 2.591 |
| Hybrid ECDSA + ML-DSA-65 | Transition Hybrid | ECC + Lattice | 1985 | 3377 | 0.392 | 0.741 | 0.264 |

## 2. Bitcoin Block-Space & Migration Fee Impact (1-in-2-out P2MR)

| Scheme | Witness (B) | Est. vsize (vB) | Fee @10 sat/vB | Fee @50 sat/vB | Fee @100 sat/vB | Max tx/block | Days for 10M UTXOs (100% blocks) |
|---|---:|---:|---:|---:|---:|---:|---:|
| BIP-340 Schnorr (baseline) | 140 | 172 | 1720 sats | 8600 sats | 17200 sats | 5813 | 11.9 d |
| ECDSA secp256k1 (baseline) | 141 | 173 | 1730 sats | 8650 sats | 17300 sats | 5780 | 12.0 d |
| ML-DSA-44 | 3776 | 1081 | 10810 sats | 54050 sats | 108100 sats | 925 | 75.1 d |
| ML-DSA-65 | 5305 | 1464 | 14640 sats | 73200 sats | 146400 sats | 683 | 101.7 d |
| ML-DSA-87 | 7263 | 1953 | 19530 sats | 97650 sats | 195300 sats | 512 | 135.6 d |
| FN-DSA-512 (Falcon) | 1607 | 539 | 5390 sats | 26950 sats | 53900 sats | 1855 | 37.4 d |
| FN-DSA-1024 (Falcon) | 3117 | 917 | 9170 sats | 45850 sats | 91700 sats | 1090 | 63.7 d |
| SLH-DSA-SHA2-128s | 7932 | 2120 | 21200 sats | 106000 sats | 212000 sats | 471 | 147.4 d |
| SLH-DSA-SHA2-256s | 29900 | 7612 | 76120 sats | 380600 sats | 761200 sats | 131 | 530.1 d |
| Hybrid ECDSA + ML-DSA-65 | 5406 | 1489 | 14890 sats | 74450 sats | 148900 sats | 671 | 103.5 d |

> **Notes:** (1) On-chain PQC spending requires future Bitcoin consensus opcodes; the witness sizes above reflect raw public-key + signature reveal inside a BIP-360 depth-1 script-path spend. (2) SLH-DSA-s trades larger witnesses and slower signing for minimal hash-only mathematical assumptions (crypto-agility backup to lattices).

