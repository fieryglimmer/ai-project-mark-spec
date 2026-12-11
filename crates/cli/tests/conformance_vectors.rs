use c2pa_project_core::catalog::{CatalogEntry, DistributionScope, SplitSheetProposal};
use serde_json::Value;

#[test]
fn conformance_vectors_validate_positive_and_reject_negative() {
    let prov: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/valid_code_provenance.json"
    ))
    .unwrap();
    assert_eq!(prov["claim_version"], "0.3.0");
    assert_eq!(prov["eu_ai_act_article_50_4_human_reviewed"], true);

    let valid_cat: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/valid_multi_holder_split_sheet.json"
    ))
    .unwrap();
    let ok_entry = CatalogEntry::propose_split_sheet(SplitSheetProposal {
        catalog_id: valid_cat["catalog_id"].as_str().unwrap().into(),
        title: valid_cat["title"].as_str().unwrap().into(),
        copyright_or_patent_ref: None,
        content_sha256: valid_cat["content_sha256"].as_str().unwrap().into(),
        perceptual_hash_hex: None,
        dct_claim_prefix_hex: None,
        distribution_scope: DistributionScope::GlobalIncludingEu,
        splits: vec![
            ("did:web:songwriter.example".into(), 6000),
            ("did:web:producer.example".into(), 4000),
        ],
        standing_offer: None,
    });
    assert!(ok_entry.is_ok());

    let bad_cat: Value = serde_json::from_str(include_str!(
        "../../../test-vectors/invalid_split_sum_9000.json"
    ))
    .unwrap();
    let bad_entry = CatalogEntry::propose_split_sheet(SplitSheetProposal {
        catalog_id: bad_cat["catalog_id"].as_str().unwrap().into(),
        title: bad_cat["title"].as_str().unwrap().into(),
        copyright_or_patent_ref: None,
        content_sha256: bad_cat["content_sha256"].as_str().unwrap().into(),
        perceptual_hash_hex: None,
        dct_claim_prefix_hex: None,
        distribution_scope: DistributionScope::UsNonEuOnly,
        splits: vec![
            ("did:web:songwriter.example".into(), 5000),
            ("did:web:producer.example".into(), 4000),
        ],
        standing_offer: None,
    });
    assert!(bad_entry.is_err());
}
