use std::fs;
use std::process::Command;

#[test]
fn e2e_cli_propose_and_bilateral_sign_agreement() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "c2pa_cli_e2e_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&tmp_dir).unwrap();
    let ag_path = tmp_dir.join("agreement.json");

    let mark_bin = env!("CARGO_BIN_EXE_c2pa-mark");

    // 1. Propose terms via CLI
    let out1 = Command::new(mark_bin)
        .args([
            "propose-terms",
            "--out",
            ag_path.to_str().unwrap(),
            "--project",
            "550e8400-e29b-41d4-a716-446655440000",
            "--title",
            "CLI E2E Agreement Test",
            "--human-did",
            "did:web:creator.example",
            "--buyer-id",
            "buyer-e2e-01",
            "--fee-micros",
            "1000000000",
            "--preset",
            "creator-protected",
        ])
        .output()
        .expect("failed to execute c2pa-mark propose-terms");
    assert!(
        out1.status.success(),
        "propose-terms failed: {}",
        String::from_utf8_lossy(&out1.stderr)
    );

    // 2. Human creator signs via CLI
    let out2 = Command::new(mark_bin)
        .args([
            "sign-terms",
            "--file",
            ag_path.to_str().unwrap(),
            "--role",
            "human-creator",
            "--signer-did",
            "did:web:creator.example",
            "--signing-key-hex",
            "1111111111111111111111111111111111111111111111111111111111111111",
        ])
        .output()
        .expect("failed to execute c2pa-mark sign-terms (creator)");
    assert!(out2.status.success());

    // 3. AI operator counter-signs via CLI -> Bilateral Settlement Ready: true
    let out3 = Command::new(mark_bin)
        .args([
            "sign-terms",
            "--file",
            ag_path.to_str().unwrap(),
            "--role",
            "ai-operator",
            "--signer-did",
            "did:web:ai.example",
            "--signing-key-hex",
            "2222222222222222222222222222222222222222222222222222222222222222",
        ])
        .output()
        .expect("failed to execute c2pa-mark sign-terms (ai)");
    assert!(out3.status.success());
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    assert!(stdout3.contains("Bilateral Settlement Ready: true"));

    let _ = fs::remove_dir_all(&tmp_dir);
}
