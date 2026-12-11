use c2pa_project_core::anti_gaming::{verify_supersession_chain, ManifestRevision};

#[test]
fn test_runtime_key_continuity_and_replay_protection() {
    let genesis = ManifestRevision {
        sha256: "a".repeat(64),
        signer_kid: "did:web:creator.example#key-1".into(),
        seq: 1,
        supersedes: None,
        training_policy: "do-not-train".into(),
    };
    let valid_update = ManifestRevision {
        sha256: "b".repeat(64),
        signer_kid: "did:web:creator.example#key-1".into(),
        seq: 2,
        supersedes: Some("a".repeat(64)),
        training_policy: "allow-train".into(),
    };
    let attacker_flip = ManifestRevision {
        signer_kid: "did:web:scraper.example#key-9".into(),
        ..valid_update.clone()
    };
    let stale_replay = ManifestRevision {
        seq: 1,
        ..valid_update.clone()
    };
    let wrong_parent = ManifestRevision {
        supersedes: Some("f".repeat(64)),
        ..valid_update.clone()
    };

    assert!(verify_supersession_chain(&genesis, &valid_update).is_ok());
    assert_eq!(
        verify_supersession_chain(&genesis, &attacker_flip),
        Err("ERR_KEY_CONTINUITY_VIOLATION")
    );
    assert_eq!(
        verify_supersession_chain(&genesis, &stale_replay),
        Err("ERR_STALE_SEQUENCE_REPLAY")
    );
    assert_eq!(
        verify_supersession_chain(&genesis, &wrong_parent),
        Err("ERR_INVALID_SUPERSEDES_DIGEST")
    );
}

#[test]
fn test_three_state_provenance_and_drm_non_conferral() {
    use c2pa_project_core::anti_gaming::{evaluate_three_state_write, WriteAuthorization};

    let open_upstream = ManifestRevision {
        sha256: "1".repeat(64),
        signer_kid: "did:web:upstream.example#key-1".into(),
        seq: 1,
        supersedes: None,
        training_policy: "allow-train".into(),
    };
    let restricted_upstream = ManifestRevision {
        training_policy: "do-not-train".into(),
        ..open_upstream.clone()
    };
    let downstream = ManifestRevision {
        sha256: "2".repeat(64),
        signer_kid: "did:web:studio.example#key-1".into(),
        seq: 1,
        supersedes: None,
        training_policy: "do-not-train".into(),
    };

    assert_eq!(
        evaluate_three_state_write(None, &downstream, false, false),
        Ok(WriteAuthorization::GenesisUnmarkedWithNonConferralNotice)
    );
    assert_eq!(
        evaluate_three_state_write(Some(&open_upstream), &downstream, true, false),
        Ok(WriteAuthorization::DownstreamIngredientPreservingOriginal)
    );
    assert_eq!(
        evaluate_three_state_write(Some(&restricted_upstream), &downstream, false, false),
        Err("ERR_MARK_IMMUTABLE_EXISTING_OWNER")
    );
}
