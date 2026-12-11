#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRevision {
    pub sha256: String,
    pub signer_kid: String,
    pub seq: u64,
    pub supersedes: Option<String>,
    pub training_policy: String,
}

pub fn verify_supersession_chain(
    genesis: &ManifestRevision,
    update: &ManifestRevision,
) -> Result<(), &'static str> {
    if genesis.signer_kid != update.signer_kid {
        return Err("ERR_KEY_CONTINUITY_VIOLATION");
    }
    if update.seq <= genesis.seq {
        return Err("ERR_STALE_SEQUENCE_REPLAY");
    }
    match &update.supersedes {
        Some(prev) if prev == &genesis.sha256 => Ok(()),
        _ => Err("ERR_INVALID_SUPERSEDES_DIGEST"),
    }
}

pub fn inspect_and_authorize_write(
    existing: Option<&ManifestRevision>,
    candidate: &ManifestRevision,
    unanimous_stakeholder_cosigned: bool,
) -> Result<String, &'static str> {
    match existing {
        None => Ok("NO_EXISTING_MARK: Authorized to write genesis seq 1".into()),
        Some(prev) => {
            let report = format!(
                "EXISTING_MARK_FOUND: signer_kid={}, seq={}, sha256={}, policy={}",
                prev.signer_kid, prev.seq, prev.sha256, prev.training_policy
            );
            if prev.signer_kid != candidate.signer_kid && !unanimous_stakeholder_cosigned {
                return Err("ERR_MARK_IMMUTABLE_EXISTING_OWNER");
            }
            verify_supersession_chain(prev, candidate)?;
            Ok(report)
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum WriteAuthorization {
    GenesisUnmarkedWithNonConferralNotice,
    DownstreamIngredientPreservingOriginal,
    OwnerOrStakeholderSupersede,
}

pub fn evaluate_three_state_write(
    existing: Option<&ManifestRevision>,
    candidate: &ManifestRevision,
    existing_allows_derivatives: bool,
    unanimous_stakeholder_cosigned: bool,
) -> Result<WriteAuthorization, &'static str> {
    match existing {
        None => Ok(WriteAuthorization::GenesisUnmarkedWithNonConferralNotice),
        Some(prev) => {
            if prev.signer_kid == candidate.signer_kid || unanimous_stakeholder_cosigned {
                verify_supersession_chain(prev, candidate)?;
                Ok(WriteAuthorization::OwnerOrStakeholderSupersede)
            } else if existing_allows_derivatives && prev.training_policy != "do-not-train" {
                Ok(WriteAuthorization::DownstreamIngredientPreservingOriginal)
            } else {
                Err("ERR_MARK_IMMUTABLE_EXISTING_OWNER")
            }
        }
    }
}
