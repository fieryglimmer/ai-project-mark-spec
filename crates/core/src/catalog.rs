// crates/core/src/catalog.rs
//
// Content-agnostic voluntary IP catalog registration supporting solo creators
// and unanimous multi-owner 10,000 bps split sheets with deterministic sub-splits.

use crate::agreement::PartySignature;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use p256::ecdsa::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClearanceError {
    #[error("split sheet must sum to exactly 10,000 bps (found {0} bps)")]
    InvalidSplitSum(u32),
    #[error("invalid catalog signature for '{holder_did}': {reason}")]
    InvalidSignature { holder_did: String, reason: String },
    #[error("unanimous co-owner consent incomplete on '{title}' ({catalog_id}): missing signature from '{missing_holder_did}'")]
    PendingCoOwnerConsent {
        catalog_id: String,
        title: String,
        missing_holder_did: String,
    },
    #[error("unconsented use blocked: work '{title}' ({catalog_id}) requires explicit upstream rights-holder consent")]
    HoldForExplicitConsent { catalog_id: String, title: String },
    #[error("standing offer terms tampered or mismatched for '{0}'")]
    StandingOfferTampered(String),
    #[error("ownership disputed on '{title}' ({catalog_id}): royalties frozen in escrow until resolved")]
    DisputedHold { catalog_id: String, title: String },
    #[error("combined upstream royalties ({total_upstream_bps} bps) exceed maximum allowed ceiling ({max_allowed_bps} bps)")]
    StackedRoyaltyCapExceeded { total_upstream_bps: u32, max_allowed_bps: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DistributionScope {
    UsNonEuOnly,
    GlobalIncludingEu,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RightsHolderShare {
    pub holder_did: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payee_did: Option<String>,
    pub share_bps: u32,
    pub signature: Option<PartySignature>,
    pub offer_signature_base64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode")]
pub enum LicensingPosture {
    AllRightsReserved,
    DisputedHold { dispute_case_id: String },
    StandingLicenseOffer {
        derivative_royalty_bps: u32,
        termination_cap_bps: Option<u32>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogEntry {
    pub catalog_id: String,
    pub title: String,
    pub copyright_or_patent_ref: Option<String>,
    pub content_sha256: String,
    pub perceptual_hash_hex: Option<String>,
    pub dct_claim_prefix_hex: Option<String>,
    pub distribution_scope: DistributionScope,
    pub rights_holders: Vec<RightsHolderShare>,
    pub licensing_posture: LicensingPosture,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderPayout {
    pub holder_did: String,
    pub share_bps: u32,
    pub amount_micros: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClearanceOutcome {
    VerifiedClear,
    StandingOfferAccepted {
        catalog_id: String,
        agreed_royalty_bps: u32,
        termination_cap_bps: Option<u32>,
        rights_holders: Vec<RightsHolderShare>,
    },
}

impl CatalogEntry {
    fn canonical_digest(
        catalog_id: &str,
        content_sha256: &str,
        scope: DistributionScope,
        holders: &[(String, u32)],
    ) -> [u8; 32] {
        let split_str: Vec<String> = holders.iter().map(|(d, b)| format!("{}:{}", d, b)).collect();
        let payload = format!(
            "c2pa.catalog.v2|{}|{}|{:?}|{}",
            catalog_id,
            content_sha256,
            scope,
            split_str.join(",")
        );
        Sha256::digest(payload.as_bytes()).into()
    }

    fn offer_digest(catalog_id: &str, royalty_bps: u32, cap_bps: Option<u32>) -> [u8; 32] {
        let payload = format!(
            "c2pa.standing_offer.v2|{}|{}|{:?}",
            catalog_id, royalty_bps, cap_bps
        );
        Sha256::digest(payload.as_bytes()).into()
    }

    /// Propose a single-owner or multi-owner catalog registration; rejects split sheets != 10,000 bps.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_split_sheet(
        catalog_id: impl Into<String>,
        title: impl Into<String>,
        copyright_or_patent_ref: Option<String>,
        content_sha256: impl Into<String>,
        perceptual_hash_hex: Option<String>,
        dct_claim_prefix_hex: Option<String>,
        distribution_scope: DistributionScope,
        splits: Vec<(String, u32)>,
        standing_offer: Option<(u32, Option<u32>)>,
    ) -> Result<Self, ClearanceError> {
        let sum: u32 = splits.iter().map(|(_, bps)| *bps).sum();
        if sum != 10_000 || splits.is_empty() {
            return Err(ClearanceError::InvalidSplitSum(sum));
        }

        let rights_holders = splits
            .into_iter()
            .map(|(holder_did, share_bps)| RightsHolderShare {
                holder_did,
                payee_did: None,
                share_bps,
                signature: None,
                offer_signature_base64: None,
            })
            .collect();

        let posture = match standing_offer {
            None => LicensingPosture::AllRightsReserved,
            Some((derivative_royalty_bps, termination_cap_bps)) => {
                LicensingPosture::StandingLicenseOffer {
                    derivative_royalty_bps,
                    termination_cap_bps,
                }
            }
        };

        Ok(Self {
            catalog_id: catalog_id.into(),
            title: title.into(),
            copyright_or_patent_ref,
            content_sha256: content_sha256.into(),
            perceptual_hash_hex,
            dct_claim_prefix_hex,
            distribution_scope,
            rights_holders,
            licensing_posture: posture,
        })
    }

    /// Attach a co-owner's `ES256` signature over the split sheet (and standing offer if configured).
    pub fn sign_co_owner(
        &mut self,
        holder_did: &str,
        signed_at_utc: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<(), ClearanceError> {
        let split_pairs: Vec<(String, u32)> = self
            .rights_holders
            .iter()
            .map(|h| (h.holder_did.clone(), h.share_bps))
            .collect();
        let digest = Self::canonical_digest(
            &self.catalog_id,
            &self.content_sha256,
            self.distribution_scope,
            &split_pairs,
        );

        let holder = self
            .rights_holders
            .iter_mut()
            .find(|h| h.holder_did == holder_did)
            .ok_or_else(|| ClearanceError::InvalidSignature {
                holder_did: holder_did.to_string(),
                reason: "DID not listed on split sheet".into(),
            })?;

        let sig: Signature = signing_key.sign(&digest);
        let pub_hex = hex::encode(signing_key.verifying_key().to_encoded_point(true).as_bytes());
        holder.signature = Some(PartySignature {
            signer_did: holder_did.to_string(),
            alg: "ES256".into(),
            public_key_hex: pub_hex,
            signature_base64: BASE64.encode(sig.to_bytes()),
            signed_at_utc: signed_at_utc.into(),
        });

        if let LicensingPosture::StandingLicenseOffer {
            derivative_royalty_bps,
            termination_cap_bps,
        } = self.licensing_posture
        {
            let odigest = Self::offer_digest(&self.catalog_id, derivative_royalty_bps, termination_cap_bps);
            let osig: Signature = signing_key.sign(&odigest);
            holder.offer_signature_base64 = Some(BASE64.encode(osig.to_bytes()));
        }

        Ok(())
    }

    /// Verify 10,000 bps conservation and unanimous cryptographic signatures across all co-owners.
    pub fn sign_co_owner_hex(
        &mut self,
        holder_did: &str,
        signed_at_utc: impl Into<String>,
        signing_key_hex: &str,
    ) -> Result<(), ClearanceError> {
        let key_bytes = hex::decode(signing_key_hex.trim()).map_err(|e| ClearanceError::InvalidSignature {
            holder_did: holder_did.to_string(),
            reason: format!("invalid hex key: {e}"),
        })?;
        let sk = SigningKey::from_slice(&key_bytes).map_err(|e| ClearanceError::InvalidSignature {
            holder_did: holder_did.to_string(),
            reason: format!("invalid P-256 key: {e}"),
        })?;
        self.sign_co_owner(holder_did, signed_at_utc, &sk)
    }

    pub fn verify_unanimous_registration(&self) -> Result<(), ClearanceError> {
        let sum: u32 = self.rights_holders.iter().map(|h| h.share_bps).sum();
        if sum != 10_000 || self.rights_holders.is_empty() {
            return Err(ClearanceError::InvalidSplitSum(sum));
        }

        let split_pairs: Vec<(String, u32)> = self
            .rights_holders
            .iter()
            .map(|h| (h.holder_did.clone(), h.share_bps))
            .collect();
        let digest = Self::canonical_digest(
            &self.catalog_id,
            &self.content_sha256,
            self.distribution_scope,
            &split_pairs,
        );

        for holder in &self.rights_holders {
            let Some(psig) = &holder.signature else {
                return Err(ClearanceError::PendingCoOwnerConsent {
                    catalog_id: self.catalog_id.clone(),
                    title: self.title.clone(),
                    missing_holder_did: holder.holder_did.clone(),
                });
            };
            let pub_bytes = hex::decode(psig.public_key_hex.trim()).map_err(|e| {
                ClearanceError::InvalidSignature {
                    holder_did: holder.holder_did.clone(),
                    reason: e.to_string(),
                }
            })?;
            let vk = VerifyingKey::from_sec1_bytes(&pub_bytes).map_err(|e| {
                ClearanceError::InvalidSignature {
                    holder_did: holder.holder_did.clone(),
                    reason: e.to_string(),
                }
            })?;
            let sig_bytes = BASE64.decode(psig.signature_base64.trim()).map_err(|e| {
                ClearanceError::InvalidSignature {
                    holder_did: holder.holder_did.clone(),
                    reason: e.to_string(),
                }
            })?;
            let sig = Signature::from_slice(&sig_bytes).map_err(|e| {
                ClearanceError::InvalidSignature {
                    holder_did: holder.holder_did.clone(),
                    reason: e.to_string(),
                }
            })?;
            vk.verify(&digest, &sig).map_err(|e| ClearanceError::InvalidSignature {
                holder_did: holder.holder_did.clone(),
                reason: e.to_string(),
            })?;
        }
        Ok(())
    }

    /// Deterministically sub-split an upstream royalty payout across all co-owners in integer micros.
    pub fn distribute_upstream_royalty(&self, total_upstream_micros: u64) -> Vec<HolderPayout> {
        let mut payouts = Vec::with_capacity(self.rights_holders.len());
        let mut allocated = 0u64;

        for holder in &self.rights_holders {
            let amt = ((total_upstream_micros as u128) * (holder.share_bps as u128) / 10_000) as u64;
            allocated = allocated.saturating_add(amt);
            payouts.push(HolderPayout {
                holder_did: holder.payee_did.clone().unwrap_or_else(|| holder.holder_did.clone()),
                share_bps: holder.share_bps,
                amount_micros: amt,
            });
        }
        if let Some(first) = payouts.first_mut() {
            first.amount_micros = first.amount_micros.saturating_add(total_upstream_micros.saturating_sub(allocated));
        }
        payouts
    }
}

pub fn pre_clear_asset(
    catalog: &[CatalogEntry],
    candidate_sha256: &str,
    candidate_phash: Option<&str>,
    candidate_dct_prefix: Option<&str>,
    accepted_standing_offer: Option<(&str, u32)>,
) -> Result<ClearanceOutcome, ClearanceError> {
    for entry in catalog {
        let exact_match = entry.content_sha256.eq_ignore_ascii_case(candidate_sha256);
        let phash_match = match (&entry.perceptual_hash_hex, candidate_phash) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };
        let dct_match = match (&entry.dct_claim_prefix_hex, candidate_dct_prefix) {
            (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
            _ => false,
        };

        if exact_match || phash_match || dct_match {
            entry.verify_unanimous_registration()?;

            match &entry.licensing_posture {
                LicensingPosture::DisputedHold { .. } => {
                    return Err(ClearanceError::DisputedHold {
                        catalog_id: entry.catalog_id.clone(),
                        title: entry.title.clone(),
                    });
                }
                LicensingPosture::AllRightsReserved => {
                    return Err(ClearanceError::HoldForExplicitConsent {
                        catalog_id: entry.catalog_id.clone(),
                        title: entry.title.clone(),
                    });
                }
                LicensingPosture::StandingLicenseOffer {
                    derivative_royalty_bps,
                    termination_cap_bps,
                } => {
                    let Some((accepted_id, accepted_bps)) = accepted_standing_offer else {
                        return Err(ClearanceError::HoldForExplicitConsent {
                            catalog_id: entry.catalog_id.clone(),
                            title: entry.title.clone(),
                        });
                    };
                    if accepted_id != entry.catalog_id || accepted_bps != *derivative_royalty_bps {
                        return Err(ClearanceError::StandingOfferTampered(entry.catalog_id.clone()));
                    }
                    let odigest = CatalogEntry::offer_digest(&entry.catalog_id, *derivative_royalty_bps, *termination_cap_bps);
                    for holder in &entry.rights_holders {
                        let psig = holder.signature.as_ref().unwrap();
                        let osig_b64 = holder.offer_signature_base64.as_ref()
                            .ok_or_else(|| ClearanceError::StandingOfferTampered(entry.catalog_id.clone()))?;
                        let pub_bytes = hex::decode(psig.public_key_hex.trim())
                            .map_err(|_| ClearanceError::StandingOfferTampered(entry.catalog_id.clone()))?;
                        let vk = VerifyingKey::from_sec1_bytes(&pub_bytes)
                            .map_err(|_| ClearanceError::StandingOfferTampered(entry.catalog_id.clone()))?;
                        let osig_bytes = BASE64.decode(osig_b64.trim())
                            .map_err(|_| ClearanceError::StandingOfferTampered(entry.catalog_id.clone()))?;
                        let osig = Signature::from_slice(&osig_bytes)
                            .map_err(|_| ClearanceError::StandingOfferTampered(entry.catalog_id.clone()))?;
                        vk.verify(&odigest, &osig)
                            .map_err(|_| ClearanceError::StandingOfferTampered(entry.catalog_id.clone()))?;
                    }

                    return Ok(ClearanceOutcome::StandingOfferAccepted {
                        catalog_id: entry.catalog_id.clone(),
                        agreed_royalty_bps: *derivative_royalty_bps,
                        termination_cap_bps: *termination_cap_bps,
                        rights_holders: entry.rights_holders.clone(),
                    });
                }
            }
        }
    }

    Ok(ClearanceOutcome::VerifiedClear)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_case_multi_holder_requires_unanimous_consent_and_subsplits_exact_micros() {
        let writer_sk = SigningKey::from_slice(&[0x55u8; 32]).unwrap();
        let prod_sk = SigningKey::from_slice(&[0x66u8; 32]).unwrap();

        // Reject split sheet that doesn't sum to 10,000 bps
        let bad_sum = CatalogEntry::propose_split_sheet(
            "cat-bad",
            "Bad Split",
            None,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            None,
            None,
            DistributionScope::GlobalIncludingEu,
            vec![("did:web:a".into(), 5000), ("did:web:b".into(), 4000)],
            None,
        );
        assert!(matches!(bad_sum, Err(ClearanceError::InvalidSplitSum(9000))));

        // Create 60% Writer / 40% Producer joint song with standing 10% derivative royalty
        let mut song = CatalogEntry::propose_split_sheet(
            "cat-song-01",
            "Joint Master & Composition",
            Some("USCO-PA-9-876-543".into()),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            None,
            None,
            DistributionScope::GlobalIncludingEu,
            vec![
                ("did:web:songwriter.example".into(), 6_000),
                ("did:web:producer.example".into(), 4_000),
            ],
            Some((1_000, Some(100_000))),
        )
        .unwrap();

        // Only songwriter signed so far -> blocked until producer co-signs!
        song.sign_co_owner("did:web:songwriter.example", "2026-11-28T19:00:00Z", &writer_sk).unwrap();
        let partial = pre_clear_asset(
            std::slice::from_ref(&song),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            None,
            None,
            Some(("cat-song-01", 1_000)),
        );
        assert!(matches!(partial, Err(ClearanceError::PendingCoOwnerConsent { .. })));

        // Producer counter-signs -> unanimous consent complete!
        song.sign_co_owner("did:web:producer.example", "2026-11-28T19:01:00Z", &prod_sk).unwrap();
        let cleared = pre_clear_asset(
            std::slice::from_ref(&song),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            None,
            None,
            Some(("cat-song-01", 1_000)),
        )
        .unwrap();
        assert!(matches!(cleared, ClearanceOutcome::StandingOfferAccepted { .. }));

        // Sub-split $100.00 (100,000,000 micros) -> $60.00 Writer / $40.00 Producer
        let payouts = song.distribute_upstream_royalty(100_000_000);
        assert_eq!(payouts[0].amount_micros, 60_000_000);
        assert_eq!(payouts[1].amount_micros, 40_000_000);
    }
}


/// Clear a multi-asset mashup bundle (e.g., beat + vocal + shader) and enforce a hard ceiling
/// on combined upstream royalties so the new creator's floor is never wiped out.
pub fn pre_clear_bundle(
    catalog: &[CatalogEntry],
    inputs: &[(&str, Option<&str>, Option<&str>)],
    accepted_offers: &[(&str, u32)],
    max_combined_upstream_bps: u32,
) -> Result<Vec<ClearanceOutcome>, ClearanceError> {
    let mut outcomes = Vec::new();
    let mut total_bps = 0u32;

    for (sha, phash, dct) in inputs {
        let accepted_for_item = accepted_offers.iter().copied().find(|(cid, _)| {
            catalog.iter().any(|e| {
                &e.catalog_id == cid
                    && (e.content_sha256.eq_ignore_ascii_case(sha)
                        || (phash.is_some() && e.perceptual_hash_hex.as_deref() == *phash)
                        || (dct.is_some() && e.dct_claim_prefix_hex.as_deref() == *dct))
            })
        });

        let res = pre_clear_asset(catalog, sha, *phash, *dct, accepted_for_item)?;
        if let ClearanceOutcome::StandingOfferAccepted { agreed_royalty_bps, .. } = &res {
            total_bps = total_bps.saturating_add(*agreed_royalty_bps);
            if total_bps > max_combined_upstream_bps {
                return Err(ClearanceError::StackedRoyaltyCapExceeded {
                    total_upstream_bps: total_bps,
                    max_allowed_bps: max_combined_upstream_bps,
                });
            }
        }
        outcomes.push(res);
    }
    Ok(outcomes)
}

#[cfg(test)]
mod mashup_and_dispute_tests {
    use super::*;

    #[test]
    fn edge_case_disputed_hold_and_stacked_mashup_cap() {
        let sk1 = SigningKey::from_slice(&[0x77u8; 32]).unwrap();
        let sk2 = SigningKey::from_slice(&[0x88u8; 32]).unwrap();

        let mut beat = CatalogEntry::propose_split_sheet(
            "cat-beat",
            "Trap Beat #9",
            None,
            "1111111111111111111111111111111111111111111111111111111111111111",
            None,
            None,
            DistributionScope::GlobalIncludingEu,
            vec![("did:web:beatmaker.example".into(), 10_000)],
            Some((1_500, None)), // 15%
        ).unwrap();
        beat.rights_holders[0].payee_did = Some("did:web:studio-treasury.example".into()); // Work-made-for-hire payee
        beat.sign_co_owner("did:web:beatmaker.example", "2026-11-28T20:00:00Z", &sk1).unwrap();

        // Verify work-made-for-hire routes payout to studio treasury while keeping beatmaker attribution
        let payouts = beat.distribute_upstream_royalty(100_000_000);
        assert_eq!(payouts[0].holder_did, "did:web:studio-treasury.example");

        let mut vocal = CatalogEntry::propose_split_sheet(
            "cat-vocal",
            "Soul Vocal Hook",
            None,
            "2222222222222222222222222222222222222222222222222222222222222222",
            None,
            None,
            DistributionScope::GlobalIncludingEu,
            vec![("did:web:vocalist.example".into(), 10_000)],
            Some((1_500, None)), // 15%
        ).unwrap();
        vocal.sign_co_owner("did:web:vocalist.example", "2026-11-28T20:01:00Z", &sk2).unwrap();

        let catalog = vec![beat.clone(), vocal];
        let inputs = vec![
            ("1111111111111111111111111111111111111111111111111111111111111111", None, None),
            ("2222222222222222222222222222222222222222222222222222222222222222", None, None),
        ];
        let accepted = vec![("cat-beat", 1_500), ("cat-vocal", 1_500)];

        // Combined 30% (3000 bps) exceeds a 25% (2500 bps) mashup ceiling -> blocked!
        let over = pre_clear_bundle(&catalog, &inputs, &accepted, 2_500);
        assert!(matches!(over, Err(ClearanceError::StackedRoyaltyCapExceeded { .. })));

        // DisputedHold freezes asset immediately
        beat.licensing_posture = LicensingPosture::DisputedHold { dispute_case_id: "DISP-2026-01".into() };
        let disputed = pre_clear_asset(&[beat], "1111111111111111111111111111111111111111111111111111111111111111", None, None, Some(("cat-beat", 1_500)));
        assert!(matches!(disputed, Err(ClearanceError::DisputedHold { .. })));
    }
}