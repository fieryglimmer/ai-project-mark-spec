#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRevision {
    pub sha256: String,
    pub signer_kid: String,
    pub seq: u64,
    pub supersedes: Option<String>,
    pub training_policy: String,
}

pub fn verify_supersession_chain(genesis: &ManifestRevision, update: &ManifestRevision) -> Result<(), &'static str> {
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
