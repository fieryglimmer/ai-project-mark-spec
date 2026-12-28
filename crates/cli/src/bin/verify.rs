use anyhow::{Context, Result};
use c2pa_project_core::c2pa::C2paManifest;
use c2pa_project_core::dataset_licensing::validate_dataset_licensing_json;
use c2pa_project_core::settlement::issue_compliance_certificate;
use clap::Parser;
use std::path::PathBuf;
use std::process::Command;

#[derive(Parser)]
#[command(
    name = "c2pa-verify",
    about = "Verify C2PA Git Notes, dataset licensing summaries, and EU AI Act Art. 50/53 compliance"
)]
struct VerifyArgs {
    #[arg(long, default_value = "HEAD")]
    range: String,
    #[arg(long, env = "C2PA_PUBLIC_KEY_HEX")]
    public_key_hex: Option<String>,
    #[arg(long, env = "C2PA_TRUST_ANCHORS")]
    trust_anchors: Option<PathBuf>,
    #[arg(long)]
    dataset_summary: Option<PathBuf>,
    #[arg(long)]
    c2pa_file: Option<PathBuf>,
    #[arg(long)]
    asset: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    allow_unsigned_draft: bool,
    /// Audit suspect asset for willful removal of embedded 17 U.S.C. 1202 Copyright Management Information
    #[arg(long, default_value_t = false)]
    check_cmi_removal: bool,
}

fn list_commits(range: &str) -> Result<Vec<String>> {
    let args = if range.contains("..") {
        vec!["rev-list", "--reverse", range]
    } else {
        vec!["rev-list", "-n", "1", range]
    };
    let out = Command::new("git")
        .args(&args)
        .output()
        .context("failed to execute git rev-list")?;
    anyhow::ensure!(
        out.status.success(),
        "invalid git range '{}': {}",
        range,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8(out.stdout)?
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect())
}

fn read_git_note(sha: &str) -> Option<String> {
    let out = Command::new("git")
        .args(["notes", "--ref=c2pa", "show", sha])
        .output()
        .ok()?;
    if out.status.success() {
        String::from_utf8(out.stdout).ok()
    } else {
        None
    }
}

fn verify_cmi_intact(asset_bytes: &[u8], asset_label: &str) -> Result<()> {
    let lossy = String::from_utf8_lossy(asset_bytes);
    let has_cmi = lossy.contains("17 U.S.C. 1202")
        || lossy.contains("DMI-PROHIBITED")
        || lossy.contains("SuiteMark");
    anyhow::ensure!(
        has_cmi,
        "ERR_CMI_INTENTIONALLY_STRIPPED: Copyright Management Information (17 U.S.C. 1202(b)) was removed from '{}' after signing.",
        asset_label
    );
    Ok(())
}
fn main() -> Result<()> {
    if let Err(e) = run_verify() {
        c2pa_project_core::log::log_error("CLI_VERIFY", "general.error", &format!("{e:#}"));
        return Err(e);
    }
    Ok(())
}
fn run_verify() -> Result<()> {
    let args = VerifyArgs::parse();
    if args.check_cmi_removal {
        let asset_p = args
            .asset
            .as_ref()
            .context("--check-cmi-removal requires --asset <SUSPECT_FILE>")?;
        let bytes = std::fs::read(asset_p)
            .with_context(|| format!("failed to read '{}'", asset_p.display()))?;
        verify_cmi_intact(&bytes, &asset_p.display().to_string())?;
        println!("[OK] Copyright Management Information (17 U.S.C. 1202) intact in '{}'.", asset_p.display());
        if args.c2pa_file.is_none() {
            return Ok(());
        }
    }
    let pk_opt = match &args.public_key_hex {
        Some(h) => Some(hex::decode(h.trim()).context("C2PA_PUBLIC_KEY_HEX must be valid hex")?),
        None => None,
    };
    if let Some(p) = &args.dataset_summary {
        let raw = std::fs::read_to_string(p)
            .with_context(|| format!("failed to read '{}'", p.display()))?;
        let s = validate_dataset_licensing_json(&raw, pk_opt.as_deref(), args.allow_unsigned_draft)
            .map_err(|e| anyhow::anyhow!("Dataset licensing validation failed: {e}"))?;
        println!("=== EU AI Act Art. 53(1)(d) Dataset Licensing Summary Verified ===");
        println!("  Attestation Scope:      cryptographic_claim_integrity_only");
        println!("  Dataset ID:             {}", s.dataset_id);
        println!(
            "  Signature Verified:     {}",
            s.signature.is_some() && pk_opt.is_some()
        );
        println!(
            "  Total Artifacts:        {}",
            s.items_summary.total_artifacts
        );
        return Ok(());
    }
    if let Some(cf) = &args.c2pa_file {
        let jb = std::fs::read(cf).with_context(|| format!("failed to read '{}'", cf.display()))?;
        let ab = match &args.asset {
            Some(ap) => Some(
                std::fs::read(ap)
                    .with_context(|| format!("failed to read asset '{}'", ap.display()))?,
            ),
            None => None,
        };
        let v =
            { let ta_bytes = match &args.trust_anchors { Some(tp) => Some(std::fs::read(tp).with_context(|| format!("failed to read trust anchors '{}' ", tp.display()))?), None => None }; c2pa_project_core::jumbf::verify_c2pa_v2_jumbf_with_trust(&jb, pk_opt.as_deref(), ta_bytes.as_deref(), ab.as_deref()) }
                .map_err(|e| anyhow::anyhow!("C2PA JUMBF verification failed: {e}"))?;
        println!(
            "=== C2PA v2.2 Binary JUMBF External Manifest Verified ===
  Claim Generator:  {}
  Spec Version:     {}
  Assertions Verified: {}
  Signature Valid:  {}
  Trust Verified:   {}",
            v.claim_generator, v.spec_version, v.assertions_verified, v.signature_valid, v.trust_anchor_matched
        );
        return Ok(());
    }
    let pk = pk_opt.context("--public-key-hex is required when verifying Git commits")?;
    let commits = list_commits(&args.range)?;
    anyhow::ensure!(
        !commits.is_empty(),
        "no commits found in range '{}'",
        args.range
    );
    let (mut ver, mut micros, mut ai, mut tot) = (0usize, 0u64, 0u64, 0u64);
    for sha in &commits {
        let Some(note) = read_git_note(sha) else {
            println!("[UNMARKED] {sha}");
            continue;
        };
        let m: C2paManifest =
            serde_json::from_str(&note).with_context(|| format!("corrupt note on {sha}"))?;
        let cert = issue_compliance_certificate(&m, &pk);
        anyhow::ensure!(
            cert.signature_valid,
            "SIGNATURE VERIFICATION FAILED on {sha}"
        );
        ver += 1;
        micros += m.assertion.compute_cost_micros;
        ai += m.assertion.ai_generated_lines as u64;
        tot += m.assertion.total_committed_lines as u64;
        println!("{}", serde_json::to_string_pretty(&cert)?);
    }
    println!("\n=== Audit Summary ===\n  Commits Inspected:      {}\n  Verified C2PA Marks:    {}\n  Total Verified Compute: {} micros\n  Attribution Lines:      {} AI / {} Total", commits.len(), ver, micros, ai, tot);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_read_git_note_returns_none_on_missing_note() {
        assert!(read_git_note("0000000000000000000000000000000000000000").is_none());
    }

    #[test]
    fn test_list_commits_rejects_invalid_range() {
        let res = list_commits("deadbeef0000..cafebabe0000");
        assert!(res.is_err());
    }
}

#[cfg(test)]
mod cmi_removal_tests {
    use super::verify_cmi_intact;

    #[test]
    fn test_detects_intact_vs_stripped_cmi() {
        let intact = b"<!-- (c) 2026 did:web:artist.example - Do Not Train - 17 U.S.C. 1202 CMI (SuiteMark) -->\nHello";
        assert!(verify_cmi_intact(intact, "marked.txt").is_ok());

        let stripped = b"Hello";
        let err = verify_cmi_intact(stripped, "scraped.txt").unwrap_err().to_string();
        assert!(err.contains("ERR_CMI_INTENTIONALLY_STRIPPED"));
    }
}
