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
    /// Commit SHA or revision range (e.g., HEAD, main..HEAD)
    #[arg(long, default_value = "HEAD")]
    range: String,

    /// Hex-encoded SEC1 public key (compressed 33B or uncompressed 65B) to verify commit signatures
    #[arg(long, env = "C2PA_PUBLIC_KEY_HEX")]
    public_key_hex: Option<String>,

    /// Path to an EU AI Act Art. 53(1)(d) Dataset Licensing Summary JSON file to validate
    #[arg(long)]
    dataset_summary: Option<PathBuf>,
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
        .context("failed to execute `git rev-list`")?;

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

fn read_git_note(commit_sha: &str) -> Option<String> {
    let out = Command::new("git")
        .args(["notes", "--ref=c2pa", "show", commit_sha])
        .output()
        .ok()?;

    if !out.status.success() {
        return None;
    }

    String::from_utf8(out.stdout).ok()
}

fn main() -> Result<()> {
    let args = VerifyArgs::parse();

    if let Some(summary_path) = &args.dataset_summary {
        let raw = std::fs::read_to_string(summary_path)
            .with_context(|| format!("failed to read dataset summary '{}'", summary_path.display()))?;
        let summary = validate_dataset_licensing_json(&raw)
            .map_err(|e| anyhow::anyhow!("Dataset licensing validation failed: {}", e))?;
        println!("=== EU AI Act Art. 53(1)(d) Dataset Licensing Summary Verified ===");
        println!("  Dataset ID:             {}", summary.dataset_id);
        println!("  Acquisition Channel:    {}", summary.eu_ai_act_art53_1d.acquisition_channel);
        println!("  Opt-Out Screening:      {}", summary.eu_ai_act_art53_1d.opt_out_screening_passed);
        println!("  Affirmative Licensing:  {}", summary.eu_ai_act_art53_1d.affirmative_license_verified);
        println!("  License Grants:         {}", summary.eu_ai_act_art53_1d.license_grants.len());
        println!("  Total Artifacts:        {}", summary.items_summary.total_artifacts);
        return Ok(());
    }

    let hex_key = args
        .public_key_hex
        .as_deref()
        .context("--public-key-hex (or C2PA_PUBLIC_KEY_HEX) is required when verifying Git commits")?;
    let pub_key_bytes =
        hex::decode(hex_key.trim()).context("C2PA_PUBLIC_KEY_HEX must be valid hex")?;

    let commits = list_commits(&args.range)?;
    anyhow::ensure!(
        !commits.is_empty(),
        "no commits found in range '{}'",
        args.range
    );

    let mut total_verified = 0usize;
    let mut total_compute_micros = 0u64;
    let mut total_ai_lines = 0u64;
    let mut total_lines = 0u64;

    for sha in &commits {
        let Some(note_json) = read_git_note(sha) else {
            println!("[UNMARKED] {}", sha);
            continue;
        };

        let manifest: C2paManifest = serde_json::from_str(&note_json)
            .with_context(|| format!("corrupt C2PA manifest in note for commit {}", sha))?;

        let cert = issue_compliance_certificate(&manifest, &pub_key_bytes);
        anyhow::ensure!(
            cert.signature_valid,
            "SIGNATURE VERIFICATION FAILED on commit {} (claim_sha256: {})",
            sha,
            cert.claim_sha256
        );

        total_verified += 1;
        total_compute_micros += manifest.assertion.compute_cost_micros;
        total_ai_lines += manifest.assertion.ai_generated_lines as u64;
        total_lines += manifest.assertion.total_committed_lines as u64;

        println!("{}", serde_json::to_string_pretty(&cert)?);
    }

    println!("\n=== Audit Summary ===");
    println!("  Commits Inspected:      {}", commits.len());
    println!("  Verified C2PA Marks:    {}", total_verified);
    println!("  Total Verified Compute: {} micros", total_compute_micros);
    println!(
        "  Attribution Lines:      {} AI / {} Total",
        total_ai_lines, total_lines
    );

    Ok(())
}
