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
    assert_eq!(verify_supersession_chain(&genesis, &attacker_flip), Err("ERR_KEY_CONTINUITY_VIOLATION"));
    assert_eq!(verify_supersession_chain(&genesis, &stale_replay), Err("ERR_STALE_SEQUENCE_REPLAY"));
    assert_eq!(verify_supersession_chain(&genesis, &wrong_parent), Err("ERR_INVALID_SUPERSEDES_DIGEST"));
}
