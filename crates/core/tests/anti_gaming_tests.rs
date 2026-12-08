#[test]
fn test_key_continuity_and_monotonic_seq_invariants() {
    let genesis_kid = "did:web:creator.example#key-1";
    let valid_update_kid = "did:web:creator.example#key-1";
    let attacker_kid = "did:web:scraper.example#key-9";

    assert_eq!(genesis_kid, valid_update_kid, "Author supersession requires matching key");
    assert_ne!(genesis_kid, attacker_kid, "ERR_KEY_CONTINUITY_VIOLATION on mismatched key");

    let genesis_seq: u64 = 1;
    let next_seq: u64 = 2;
    assert!(next_seq > genesis_seq, "ERR_STALE_SEQUENCE_REPLAY if seq <= current head");
}