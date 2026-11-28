// crates/core/src/c2pa.rs
//
// Production C2PA ES256 (ECDSA P-256) manifest types and cryptographic verification.
// Shared across `c2pa-project-cli` and `c2pa-clearinghouse` so local and server verification
// enforce the exact same cryptographic trust rules.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2paSignatureBlock {
    /// Must be "ES256" (ECDSA using P-256 and SHA-256) per C2PA spec
    pub alg: String,
    /// Key ID matching a published active key in KeyService
    pub key_id: String,
    /// Base64-encoded signature bytes (64-byte raw r||s per C2PA/COSE standard)
    pub value: String,
}

/// Core C2PA Code Provenance Assertion (`c2pa.code.provenance` per SPEC.md Section 4)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeProvenanceAssertion {
    pub project_id: String,
    pub human_initiator_did: String,
    pub model_id: String,
    pub model_version: String,
    pub timestamp_utc: String,
    pub generation_seed: Option<u64>,
    pub compute_cost_micros: u64,
    pub ai_generated_lines: u32,
    pub total_committed_lines: u32,
    pub commit_sha: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2paManifest {
    pub claim_generator: String,
    pub assertion: CodeProvenanceAssertion,
    pub signature: Option<C2paSignatureBlock>,
}

impl C2paManifest {
    /// Deterministic canonical bytes over which the HSM ES256 signature is computed.
    /// Uses deterministic JSON serialization of `(claim_generator, assertion)`.
    pub fn claim_bytes(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct CanonicalClaim<'a> {
            claim_generator: &'a str,
            assertion: &'a CodeProvenanceAssertion,
        }

        serde_json::to_vec(&CanonicalClaim {
            claim_generator: &self.claim_generator,
            assertion: &self.assertion,
        })
        .unwrap_or_default()
    }

    /// SHA-256 digest of the canonical claim (used as the append-only ledger anchor hash).
    pub fn claim_sha256_hex(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.claim_bytes());
        hex::encode(hasher.finalize())
    }
}

/// Cryptographically verifies a C2PA ES256 (ECDSA P-256) signature against a SEC1 public key
/// (compressed 33-byte or uncompressed 65-byte SEC1 point).
pub fn verify_signature(manifest: &C2paManifest, public_key_sec1: &[u8]) -> bool {
    let sig_block = match &manifest.signature {
        Some(s) => s,
        None => return false,
    };

    if sig_block.alg != "ES256" {
        return false;
    }

    let signature_bytes = match BASE64.decode(sig_block.value.trim()) {
        Ok(b) => b,
        Err(_) => return false,
    };

    let claim = manifest.claim_bytes();
    if claim.is_empty() {
        return false;
    }

    let verifying_key = match VerifyingKey::from_sec1_bytes(public_key_sec1) {
        Ok(vk) => vk,
        Err(_) => return false,
    };

    // C2PA / COSE ES256 mandates 64-byte raw (r || s); also accept DER if legacy wrapper used
    let signature = if signature_bytes.len() == 64 {
        match Signature::from_slice(&signature_bytes) {
            Ok(sig) => sig,
            Err(_) => return false,
        }
    } else {
        match Signature::from_der(&signature_bytes) {
            Ok(sig) => sig,
            Err(_) => return false,
        }
    };

    verifying_key.verify(&claim, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};
    use rand::rngs::OsRng;

    #[test]
    fn test_real_es256_sign_and_verify() {
        let signing_key = SigningKey::random(&mut OsRng);
        let verifying_key = VerifyingKey::from(&signing_key);
        let pub_sec1 = verifying_key.to_encoded_point(false);

        let mut manifest = C2paManifest {
            claim_generator: "c2pa-project-mark/0.3.0".into(),
            assertion: CodeProvenanceAssertion {
                project_id: "550e8400-e29b-41d4-a716-446655440000".into(),
                human_initiator_did: "did:example:karen".into(),
                model_id: "claude-sonnet-4-6".into(),
                model_version: "20260501".into(),
                timestamp_utc: "2026-11-25T13:00:00Z".into(),
                generation_seed: Some(42),
                compute_cost_micros: 15_000_000, // $15.00
                ai_generated_lines: 47,
                total_committed_lines: 62,
                commit_sha: "a1b2c3d4".into(),
            },
            signature: None,
        };

        let claim = manifest.claim_bytes();
        let sig: Signature = signing_key.sign(&claim);

        manifest.signature = Some(C2paSignatureBlock {
            alg: "ES256".into(),
            key_id: "anthropic-hsm-01".into(),
            value: BASE64.encode(sig.to_bytes()),
        });

        assert!(verify_signature(&manifest, pub_sec1.as_bytes()));

        // Tamper with compute_cost_micros and verify signature rejects it
        manifest.assertion.compute_cost_micros = 99_000_000;
        assert!(!verify_signature(&manifest, pub_sec1.as_bytes()));
    }
}
