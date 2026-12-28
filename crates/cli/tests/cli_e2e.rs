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

fn init_temp_git_repo(prefix: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "{}_{}",
        prefix,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-b", "main"]);
    run(&["config", "user.email", "dev@suitemark.example"]);
    run(&["config", "user.name", "SuiteMark Test"]);
    fs::write(dir.join("lib.rs"), "pub fn answer() -> u32 { 42 }\n").unwrap();
    run(&["add", "lib.rs"]);
    run(&["commit", "-m", "feat: initial human-reviewed module"]);
    dir
}

#[test]
fn e2e_cli_git_sign_and_verify_roundtrip_and_tamper_rejection() {
    let repo = init_temp_git_repo("c2pa_e2e_verify");
    let mark_bin = env!("CARGO_BIN_EXE_c2pa-mark");
    let verify_bin = env!("CARGO_BIN_EXE_c2pa-verify");
    let sk_hex = "3333333333333333333333333333333333333333333333333333333333333333";

    let pub_out = Command::new(mark_bin)
        .current_dir(&repo)
        .env("C2PA_SIGNING_KEY_HEX", sk_hex)
        .arg("show-pubkey")
        .output()
        .unwrap();
    assert!(pub_out.status.success());
    let pk_hex = String::from_utf8(pub_out.stdout)
        .unwrap()
        .lines()
        .find_map(|l| {
            l.split_whitespace()
                .find(|w| w.len() == 66 && w.chars().all(|c| c.is_ascii_hexdigit()))
        })
        .expect("expected 33-byte compressed hex pubkey")
        .to_string();

    let sign_out = Command::new(mark_bin)
        .current_dir(&repo)
        .env("C2PA_SIGNING_KEY_HEX", sk_hex)
        .args([
            "--attest-authorship",
            "--commit",
            "HEAD",
            "--human-did",
            "did:web:dev.suitemark.example",
            "--model",
            "claude-sonnet-4-6",
            "--ai-lines",
            "10",
            "--total-lines",
            "100",
            "--do-not-train",
        ])
        .output()
        .unwrap();
    assert!(
        sign_out.status.success(),
        "c2pa-mark failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let ver_ok = Command::new(verify_bin)
        .current_dir(&repo)
        .args(["--range", "HEAD", "--public-key-hex", &pk_hex])
        .output()
        .unwrap();
    assert!(
        ver_ok.status.success(),
        "c2pa-verify failed: {}",
        String::from_utf8_lossy(&ver_ok.stderr)
    );
    let ver_stdout = String::from_utf8_lossy(&ver_ok.stdout);
    assert!(
        ver_stdout.contains("\"signature_valid\": true")
            && ver_stdout.contains("\"human_oversight_attested\": true"),
        "unexpected c2pa-verify output: {ver_stdout}"
    );

    let note_show = Command::new("git")
        .current_dir(&repo)
        .args(["notes", "--ref=c2pa", "show", "HEAD"])
        .output()
        .unwrap();
    let tampered = String::from_utf8(note_show.stdout).unwrap().replacen(
        "claude-sonnet-4-6",
        "tampered-model-999",
        1,
    );
    assert!(Command::new("git")
        .current_dir(&repo)
        .args(["notes", "--ref=c2pa", "add", "-f", "-m", &tampered, "HEAD"])
        .output()
        .unwrap()
        .status
        .success());

    let ver_bad = Command::new(verify_bin)
        .current_dir(&repo)
        .args(["--range", "HEAD", "--public-key-hex", &pk_hex])
        .output()
        .unwrap();
    assert!(
        !ver_bad.status.success(),
        "expected tampered note to fail c2pa-verify"
    );
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn e2e_cli_install_hooks_and_export_web_tdm_and_dataset_verify() {
    let repo = init_temp_git_repo("c2pa_e2e_hooks_tdm");
    let mark_bin = env!("CARGO_BIN_EXE_c2pa-mark");
    let verify_bin = env!("CARGO_BIN_EXE_c2pa-verify");

    let hook_out = Command::new(mark_bin)
        .current_dir(&repo)
        .args([
            "install-hooks",
            "--project",
            "550e8400-e29b-41d4-a716-446655440000",
            "--human-did",
            "did:web:hooks.example",
            "--signing-key-hex",
            "5555555555555555555555555555555555555555555555555555555555555555",
        ])
        .output()
        .unwrap();
    assert!(
        hook_out.status.success(),
        "install-hooks failed: {}",
        String::from_utf8_lossy(&hook_out.stderr)
    );
    assert!(repo.join(".git/hooks/post-commit").exists());

    let tdm_out = Command::new(mark_bin)
        .current_dir(&repo)
        .args(["export-web-tdm", "--out-dir", repo.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        tdm_out.status.success(),
        "export-web-tdm failed: {}",
        String::from_utf8_lossy(&tdm_out.stderr)
    );
    assert!(repo.join(".well-known/tdmrep.json").exists());
    assert!(repo.join("robots.txt").exists());

    let valid_ds = repo.join("dataset-valid.json");
    fs::write(&valid_ds, r#"{"schema_version":"0.3.3","dataset_id":"ds-suitemark-001","generated_at_utc":"2026-12-11T12:00:00Z","eu_ai_act_art53_1d":{"acquisition_channel":"open_source_permissive","opt_out_screening_passed":true,"affirmative_license_verified":true,"contributor_consent_merkle_root":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","grant_combinator":"AND","license_grants":[{"license_id":"MIT","training_scope":"training_allowed","agreement_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","artifact_count":10}]},"items_summary":{"total_artifacts":10,"training_allowed_count":10,"training_conditional_count":0,"training_not_allowed_excluded_count":0},"signature":null}"#).unwrap();
    assert!(Command::new(verify_bin)
        .current_dir(&repo)
        .args([
            "--dataset-summary",
            valid_ds.to_str().unwrap(),
            "--allow-unsigned-draft"
        ])
        .output()
        .unwrap()
        .status
        .success());

    let invalid_ds = repo.join("dataset-invalid.json");
    fs::write(&invalid_ds, r#"{"schema_version":"1.0.0","dataset_id":"","spdx_license_expression":"INVALID_SPDX_$$$"}"#).unwrap();
    assert!(!Command::new(verify_bin)
        .current_dir(&repo)
        .args(["--dataset-summary", invalid_ds.to_str().unwrap()])
        .output()
        .unwrap()
        .status
        .success());
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn e2e_mcp_stdio_tools_call_signs_git_commit_and_rejects_unknown_tool() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;

    let repo = init_temp_git_repo("c2pa_e2e_mcp");
    let mcp_bin = env!("CARGO_BIN_EXE_c2pa-mcp");
    let mut child = Command::new(mcp_bin)
        .current_dir(&repo)
        .env(
            "C2PA_SIGNING_KEY_HEX",
            "4444444444444444444444444444444444444444444444444444444444444444",
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let call_ok = serde_json::json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"c2pa_mark_commit","arguments":{"project_id":"550e8400-e29b-41d4-a716-446655440000","human_initiator_did":"did:web:mcp-dev.example","model_id":"claude-sonnet-4-6","ai_generated_lines":12,"total_committed_lines":100}}});
    writeln!(stdin, "{}", call_ok).unwrap();
    stdin.flush().unwrap();

    let mut line1 = String::new();
    reader.read_line(&mut line1).unwrap();
    let resp1: serde_json::Value = serde_json::from_str(&line1).unwrap();
    assert!(
        resp1.get("result").is_some(),
        "expected result, got: {resp1}"
    );
    assert!(Command::new("git")
        .current_dir(&repo)
        .args(["notes", "--ref=c2pa", "show", "HEAD"])
        .output()
        .unwrap()
        .status
        .success());

    let call_bad = serde_json::json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"nonexistent_tool","arguments":{}}});
    writeln!(stdin, "{}", call_bad).unwrap();
    stdin.flush().unwrap();

    let mut line2 = String::new();
    reader.read_line(&mut line2).unwrap();
    let resp2: serde_json::Value = serde_json::from_str(&line2).unwrap();
    assert_eq!(resp2["error"]["code"], -32601);

    drop(stdin);
    let _ = child.wait();
    let _ = fs::remove_dir_all(&repo);
}

#[test]
fn e2e_cli_encrypted_keystore_rotation_and_ingredient_uniqueness() {
    let tmp = std::env::temp_dir().join(format!(
        "c2pa_ks_ing_{}",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    fs::create_dir_all(&tmp).unwrap();
    let mark = env!("CARGO_BIN_EXE_c2pa-mark");
    let ver = env!("CARGO_BIN_EXE_c2pa-verify");
    let (k1, k2_bad, k2_ok) = (tmp.join("k1.enc.json"), tmp.join("k2b.enc.json"), tmp.join("k2o.enc.json"));
    let pe = "C2PA_E2E_KS_PASS";

    assert!(Command::new(mark).env(pe, "SuiteMark-Pass-2026!").args(["init-key","--out-key",k1.to_str().unwrap(),"--key-id","k-v1","--actor","c2pa-mark-operator","--passphrase-env",pe]).output().unwrap().status.success());

    let dup_rot = Command::new(mark).env(pe, "SuiteMark-Pass-2026!").args(["rotate-key","--old-key",k1.to_str().unwrap(),"--new-key",k2_bad.to_str().unwrap(),"--new-key-id","k-v1","--actor","c2pa-mark-operator","--passphrase-env",pe]).output().unwrap();
    assert!(!dup_rot.status.success());
    assert!(String::from_utf8_lossy(&dup_rot.stderr).contains("ERR_DUPLICATE_KEY_ID"));

    assert!(Command::new(mark).env(pe, "SuiteMark-Pass-2026!").args(["rotate-key","--old-key",k1.to_str().unwrap(),"--new-key",k2_ok.to_str().unwrap(),"--new-key-id","k-v2","--actor","c2pa-mark-operator","--passphrase-env",pe]).output().unwrap().status.success());

    let asset = tmp.join("master.wav");
    fs::write(&asset, b"RIFF-TEST").unwrap();
    assert!(!Command::new(mark).env(pe, "SuiteMark-Pass-2026!").args(["--asset",asset.to_str().unwrap(),"--out-c2pa",tmp.join("ret.c2pa").to_str().unwrap(),"--key-file",k1.to_str().unwrap(),"--key-passphrase-env",pe,"--human-did","did:web:creator.example","--attest-authorship"]).output().unwrap().status.success());

    let (ia, ib, c2pa_ok) = (tmp.join("l.wav"), tmp.join("r.wav"), tmp.join("ok.c2pa"));
    fs::write(&ia, b"SAME-STEM").unwrap();
    fs::write(&ib, b"SAME-STEM").unwrap();
    assert!(Command::new(mark).env(pe, "SuiteMark-Pass-2026!").args(["--asset",asset.to_str().unwrap(),"--out-c2pa",c2pa_ok.to_str().unwrap(),"--key-file",k2_ok.to_str().unwrap(),"--key-passphrase-env",pe,"--human-did","did:web:creator.example","--attest-authorship","--do-not-train","--ingredient",ia.to_str().unwrap(),"--ingredient",ib.to_str().unwrap()]).output().unwrap().status.success());
    assert!(Command::new(ver).args(["--c2pa-file",c2pa_ok.to_str().unwrap(),"--asset",asset.to_str().unwrap()]).output().unwrap().status.success());

    let dup_ing = Command::new(mark).env(pe, "SuiteMark-Pass-2026!").args(["--asset",asset.to_str().unwrap(),"--out-c2pa",tmp.join("d.c2pa").to_str().unwrap(),"--key-file",k2_ok.to_str().unwrap(),"--key-passphrase-env",pe,"--human-did","did:web:creator.example","--attest-authorship","--ingredient",ia.to_str().unwrap(),"--ingredient",ia.to_str().unwrap()]).output().unwrap();
    assert!(!dup_ing.status.success());
    assert!(String::from_utf8_lossy(&dup_ing.stderr).contains("ERR_DUPLICATE_INGREDIENT_INSTANCE_ID"));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn e2e_cli_signed_external_ingredient_preservation() {
    let tmp = std::env::temp_dir().join(format!("sm_e2e_ext_ing_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let parent_asset = tmp.join("parent.txt");
    let parent_c2pa = tmp.join("parent.txt.c2pa");
    let child_asset = tmp.join("child.txt");
    let child_c2pa = tmp.join("child.txt.c2pa");
    std::fs::write(&parent_asset, b"upstream signed source bytes").unwrap();
    std::fs::write(&child_asset, b"downstream derived bytes").unwrap();

    let mark_bin = env!("CARGO_BIN_EXE_c2pa-mark");
    let verify_bin = env!("CARGO_BIN_EXE_c2pa-verify");
    let sk1 = "1111111111111111111111111111111111111111111111111111111111111111";
    let sk2 = "2222222222222222222222222222222222222222222222222222222222222222";

    let st1 = std::process::Command::new(mark_bin)
        .args(["--attest-authorship", "--signing-key-hex", sk1, "--do-not-train", "--asset"])
        .arg(&parent_asset).arg("--out-c2pa").arg(&parent_c2pa).status().unwrap();
    assert!(st1.success());

    let st2 = std::process::Command::new(mark_bin)
        .args(["--attest-authorship", "--signing-key-hex", sk2, "--do-not-train", "--ingredient"])
        .arg(&parent_asset).arg("--asset").arg(&child_asset).arg("--out-c2pa").arg(&child_c2pa).status().unwrap();
    assert!(st2.success());

    let out = std::process::Command::new(verify_bin)
        .arg("--c2pa-file").arg(&child_c2pa).arg("--asset").arg(&child_asset).output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Assertions Verified: 5"), "unexpected verify output: {stdout}");

    let child_bytes = std::fs::read(&child_c2pa).unwrap();
    let child_lossy = String::from_utf8_lossy(&child_bytes);
    assert!(child_lossy.contains("activeManifest"), "missing activeManifest in c2pa.ingredient.v3");
    assert!(child_lossy.contains("validationResults"), "missing validationResults in c2pa.ingredient.v3");
    assert!(child_lossy.contains("claimSignature.validated"), "missing claimSignature.validated");
    let _ = std::fs::remove_dir_all(&tmp);
}
#[test]
fn e2e_cli_embed_copyright_notice_and_detect_cmi_removal() {
    let dir = std::env::temp_dir().join(format!("sm_e2e_cmi_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let orig = dir.join("master.txt");
    std::fs::write(&orig, b"Original human-authored screenplay scene 1").unwrap();

    let key_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    let mark_bin = env!("CARGO_BIN_EXE_c2pa-mark");
    let verify_bin = env!("CARGO_BIN_EXE_c2pa-verify");

    // 1) Sign with --embed-copyright-notice & --do-not-train (creates master-marked.txt + .c2pa)
    let out = std::process::Command::new(mark_bin)
        .env("C2PA_SIGNING_KEY_HEX", key_hex)
        .args([
            "--attest-authorship",
            "--do-not-train",
            "--embed-copyright-notice",
            "--human-did",
            "did:web:writer.example",
            "--asset",
            orig.to_str().unwrap(),
            "--out-c2pa",
            dir.join("master-marked.txt.c2pa").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "c2pa-mark failed: {}", String::from_utf8_lossy(&out.stderr));

    // Verify original raw master was NOT mutated
    assert_eq!(std::fs::read(&orig).unwrap(), b"Original human-authored screenplay scene 1");
    let marked = dir.join("master-marked.txt");
    assert!(marked.exists(), "master-marked.txt was not created");

    // 2) Verify intact CMI passes --check-cmi-removal
    let ok_v = std::process::Command::new(verify_bin)
        .args(["--check-cmi-removal", "--asset", marked.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ok_v.status.success(), "expected intact CMI to pass: {}", String::from_utf8_lossy(&ok_v.stderr));

    // 3) Simulate AI scraper stripping the copyright header and verify detection fails with ERR_CMI_INTENTIONALLY_STRIPPED
    let scraped = dir.join("scraped.txt");
    std::fs::write(&scraped, b"Original human-authored screenplay scene 1").unwrap();
    let bad_v = std::process::Command::new(verify_bin)
        .args(["--check-cmi-removal", "--asset", scraped.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!bad_v.status.success(), "expected stripped CMI to fail");
    let stderr = String::from_utf8_lossy(&bad_v.stderr);
    assert!(stderr.contains("ERR_CMI_INTENTIONALLY_STRIPPED"), "unexpected stderr: {stderr}");

    let _ = std::fs::remove_dir_all(&dir);
}
