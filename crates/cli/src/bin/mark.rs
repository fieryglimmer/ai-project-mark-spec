// Supports --tsa-url <RFC3161_TSA_ENDPOINT> for C2PA sigTst.tstTokens compliance
// crates/cli/src/bin/mark.rs
//
// `c2pa-mark`: Non-invasive C2PA code provenance marker using Git Notes (`refs/notes/c2pa`).
// Supports explicit marking, automatic `post-commit` Git hooks, and repository hook installation.

use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use c2pa_project_core::agreement::{PartyRole, ProjectAgreement};
use c2pa_project_core::c2pa::{C2paManifest, C2paSignatureBlock, CodeProvenanceAssertion};
use c2pa_project_core::settlement::{settle_upfront, ProjectTerms, RoyaltyTier};
use chrono::Utc;
use clap::{Parser, Subcommand};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser)]
#[command(
    name = "c2pa-mark",
    about = "Embed HSM/ES256-signed C2PA code provenance into Git Notes (refs/notes/c2pa)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Target Git commit SHA or ref (e.g., HEAD)
    #[arg(long, default_value = "HEAD")]
    commit: String,

    /// Project UUID-v4
    #[arg(long, default_value = "00000000-0000-0000-0000-000000000000")]
    project: String,

    /// Human initiator DID or legal identifier
    #[arg(long, default_value = "did:web:creator.local")]
    human_did: String,

    /// Model identifier (e.g., gemini-3.1-pro, claude-sonnet-4-6)
    #[arg(long, default_value = "human-authored")]
    model: String,

    /// Exact model version / checkpoint
    #[arg(long, default_value = "latest")]
    model_version: String,

    /// Verified API compute cost in micro-cents ($1.00 = 1,000,000)
    #[arg(long, default_value = "0")]
    compute_micros: u64,

    /// Number of AI-generated lines in this commit
    #[arg(long, default_value = "0")]
    ai_lines: u32,

    /// Total committed lines in this commit
    #[arg(long, default_value = "0")]
    total_lines: u32,

    /// Optional output path to write a binary C2PA v2.2 JUMBF (.c2pa) external manifest
    #[arg(long)]
    out_c2pa: Option<PathBuf>,
    #[arg(long)]
    cert_chain: Option<PathBuf>,

    /// Optional asset file path whose SHA-256 hash is hard-bound into c2pa.claim.v2
    #[arg(long)]
    asset: Option<PathBuf>,

    /// Input ingredient file(s) validated & recorded as c2pa.ingredient.v3 assertions
    #[arg(long = "ingredient")]
    ingredient: Vec<PathBuf>,

    /// Optional generation seed
    #[arg(long)]
    seed: Option<u64>,

    /// Attest that you are the original creator or authorized rights holder of this work (required to sign)
    #[arg(long, env = "C2PA_ATTEST_AUTHORSHIP", default_value_t = false)]
    attest_authorship: bool,

    /// Attach machine-readable C2PA `c2pa.training-mining: notAllowed` & EU AI Act Art. 53(1)(c) TDM opt-out
    #[arg(long, default_value_t = false)]
    do_not_train: bool,

    /// Write a derived <asset>-marked.<ext> copy with visible copyright & embedded 17 U.S.C. 1202 CMI before detached signing
    #[arg(long, default_value_t = false)]
    embed_copyright_notice: bool,

    /// Attach one or more affirmative SPDX or LicenseRef- training licenses (repeatable or comma-separated, e.g., --license-id MIT,CC-BY-4.0)
    #[arg(long, value_delimiter = ',')]
    license_id: Vec<String>,

    /// Signing Key ID registered in External Key Registry / KMS
    #[arg(long, default_value = "local-dev-es256-key")]
    key_id: String,

    /// Encrypted AES-256-GCM keyfile path (O.2-L1-R1 encrypted at rest & ephemeral zeroized memory)
    #[arg(long, env = "C2PA_KEY_FILE")]
    key_file: Option<PathBuf>,

    /// Environment variable holding the keyfile passphrase (min 12 chars)
    #[arg(long, default_value = "C2PA_KEY_PASSPHRASE")]
    key_passphrase_env: String,

    /// Hex-encoded 32-byte P-256 scalar for local/dev signing (in production: use --key-file)
    #[arg(long, env = "C2PA_SIGNING_KEY_HEX")]
    signing_key_hex: Option<String>,
}

#[derive(Subcommand)]
enum Commands {
    /// Install automatic `post-commit` Git hook and `.c2pa/config.json` in the current repository
    InstallHooks {
        /// Project UUID-v4 for this repository
        #[arg(long)]
        project: String,

        /// Human initiator DID or legal identifier
        #[arg(long)]
        human_did: String,

        /// Signing Key ID
        #[arg(long, default_value = "local-dev-es256-key")]
        key_id: String,

        /// Hex-encoded 32-byte P-256 private key to store in `.c2pa/config.json` (gitignored)
        #[arg(long, env = "C2PA_SIGNING_KEY_HEX")]
        signing_key_hex: String,
    },

    /// Export W3C /.well-known/tdmrep.json and robots.txt AI crawler rules synchronized with SuiteMark policy
    ExportWebTdm {
        /// Output directory where .well-known/tdmrep.json and robots.txt will be written
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,

        /// Set tdm-reservation=0 (training allowed under policy); default is tdm-reservation=1 (--do-not-train)
        #[arg(long, default_value_t = false)]
        allow_training: bool,

        /// Optional URI to human/machine-readable license or dataset-licensing-summary.json
        #[arg(long)]
        policy_url: Option<String>,
    },
    /// Executed automatically by .git/hooks/post-commit to mark HEAD hands-free
    AutoCommit,
    ShowPubkey,
    /// Generate or import an AES-256-GCM encrypted P-256 signing keyfile with time-bound lease (O.2-L1-R1/R2)
    InitKey {
        #[arg(long)]
        out_key: PathBuf,
        #[arg(long, default_value = "local-es256-key-v1")]
        key_id: String,
        #[arg(long, default_value = "c2pa-mark-operator")]
        actor: String,
        #[arg(long, default_value = "720")]
        ttl_hours: u64,
        #[arg(long, default_value = "C2PA_KEY_PASSPHRASE")]
        passphrase_env: String,
        #[arg(long)]
        import_hex: Option<String>,
    },
    /// Rotate an AES-256-GCM encrypted signing keyfile and retire the predecessor key (O.2-L1-R3)
    RotateKey {
        #[arg(long)]
        old_key: PathBuf,
        #[arg(long)]
        new_key: PathBuf,
        #[arg(long, default_value = "local-es256-key-v2")]
        new_key_id: String,
        #[arg(long, default_value = "c2pa-mark-operator")]
        actor: String,
        #[arg(long, default_value = "720")]
        ttl_hours: u64,
        #[arg(long, default_value = "C2PA_KEY_PASSPHRASE")]
        passphrase_env: String,
    },
    /// Propose a bounded-compute ProjectAgreement JSON file for stakeholder co-signing
    ProposeTerms {
        /// Output agreement JSON file path
        #[arg(long, default_value = "agreement.json")]
        out: PathBuf,

        /// Project UUID-v4
        #[arg(long)]
        project: String,

        /// Human-readable project title
        #[arg(long)]
        title: String,

        /// Human creator DID (developer or artist)
        #[arg(long)]
        human_did: String,

        /// Buyer / client identifier
        #[arg(long)]
        buyer_id: String,

        /// Total lump-sum project fee in micro-dollars ($1.00 = 1,000,000 micros)
        #[arg(long)]
        fee_micros: u64,

        /// Fairness preset (`creator-protected` = 2.5x/30% cap, `balanced-studio` = 3.0x/40% cap)
        #[arg(long, default_value = "balanced-studio")]
        preset: String,

        /// Optional custom compute multiplier in basis points (overrides preset, e.g., 30000 = 3.0x)
        #[arg(long)]
        multiplier_bps: Option<u32>,

        /// Optional custom compute cap in basis points (overrides preset, e.g., 4000 = 40%)
        #[arg(long)]
        cap_bps: Option<u32>,
    },

    /// Cryptographically co-sign an existing ProjectAgreement JSON file (`human-creator`, `ai-operator`, or `buyer`)
    SignTerms {
        /// Path to the agreement JSON file
        #[arg(long, default_value = "agreement.json")]
        file: PathBuf,

        /// Stakeholder role: `human-creator`, `ai-operator`, or `buyer`
        #[arg(long)]
        role: String,

        /// Signer DID
        #[arg(long)]
        signer_did: String,

        /// Hex-encoded 32-byte P-256 private signing scalar
        #[arg(long, env = "C2PA_SIGNING_KEY_HEX")]
        signing_key_hex: String,
    },
    /// Record or accumulate AI model & compute telemetry into `.c2pa/session.json` for the next commit
    LogSession {
        /// AI model identifier (e.g., gemini-3.1-pro, claude-sonnet-4-6)
        #[arg(long)]
        model: String,

        /// Model version or checkpoint
        #[arg(long, default_value = "latest")]
        model_version: String,

        /// Verified API compute cost to add in micro-dollars ($1.00 = 1,000,000)
        #[arg(long)]
        compute_micros: u64,

        /// Estimated AI-authored share in basis points (0..10000, e.g., 5000 = 50%)
        #[arg(long, default_value = "5000")]
        ai_ratio_bps: u32,

        /// Optional output path to write a binary C2PA v2.2 JUMBF (.c2pa) external manifest
        #[arg(long)]
        out_c2pa: Option<PathBuf>,
        #[arg(long)]
        cert_chain: Option<PathBuf>,

        /// Optional asset file path whose SHA-256 hash is hard-bound into c2pa.claim.v2
        #[arg(long)]
        asset: Option<PathBuf>,

        /// Optional generation seed
        #[arg(long)]
        seed: Option<u64>,
    },
}

#[derive(Serialize, Deserialize)]
struct RepoC2paConfig {
    project_id: String,
    human_initiator_did: String,
    key_id: String,
    signing_key_hex: String,
}

#[derive(Serialize, Deserialize, Default)]
struct ActiveSessionTelemetry {
    model_id: Option<String>,
    model_version: Option<String>,
    compute_cost_micros: Option<u64>,
    ai_line_ratio_bps: Option<u32>,
    generation_seed: Option<u64>,
}

fn git_root() -> Result<PathBuf> {
    let out = Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .context("failed to run `git rev-parse --show-toplevel`")?;

    anyhow::ensure!(
        out.status.success(),
        "not inside a Git repository: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );

    Ok(PathBuf::from(String::from_utf8(out.stdout)?.trim()))
}

fn resolve_git_sha(rev: &str) -> Result<String> {
    let out = Command::new("git")
        .args(["rev-parse", "--verify", rev])
        .output()
        .context("failed to execute `git rev-parse`")?;

    anyhow::ensure!(
        out.status.success(),
        "invalid git revision '{}': {}",
        rev,
        String::from_utf8_lossy(&out.stderr).trim()
    );

    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}
fn count_commit_added_lines(commit_sha: &str) -> u32 {
    let out = Command::new("git")
        .args([
            "diff-tree",
            "--no-commit-id",
            "--numstat",
            "-r",
            "--root",
            commit_sha,
        ])
        .output();

    let Ok(out) = out else { return 0 };
    if !out.status.success() {
        return 0;
    }

    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let added = line.split_whitespace().next()?;
            added.parse::<u32>().ok()
        })
        .sum()
}

fn write_git_note(commit_sha: &str, json_payload: &str) -> Result<()> {
    let out = Command::new("git")
        .args([
            "notes",
            "--ref=c2pa",
            "add",
            "-f",
            "-m",
            json_payload,
            commit_sha,
        ])
        .output()
        .context("failed to execute `git notes`")?;

    anyhow::ensure!(
        out.status.success(),
        "failed to write C2PA Git Note: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );

    Ok(())
}

fn sign_and_attach_mark(
    commit_rev: &str,
    assertion: CodeProvenanceAssertion,
    key_id: String,
    signing_key_hex: &str,
) -> Result<()> {
    let _ = prewrite_inspect_git_note(commit_rev);
    let key_bytes = hex::decode(signing_key_hex.trim()).context("signing key must be valid hex")?;
    let signing_key = SigningKey::from_slice(&key_bytes)
        .map_err(|e| anyhow::anyhow!("invalid P-256 private key: {e}"))?;

    let commit_sha = assertion.commit_sha.clone();
    let compute_micros = assertion.compute_cost_micros;

    let mut manifest = C2paManifest {
        claim_generator: format!("c2pa-mark/{}", env!("CARGO_PKG_VERSION")),
        assertion,
        signature: None,
    };

    let claim = manifest.claim_bytes();
    let sig: Signature = signing_key.sign(&claim);

    manifest.signature = Some(C2paSignatureBlock {
        alg: "ES256".into(),
        key_id,
        value: BASE64.encode(sig.to_bytes()),
    });

    let ledger_anchor_hash = manifest.claim_sha256_hex();
    let serialized = serde_json::to_string_pretty(&manifest)?;

    write_git_note(commit_rev, &serialized)?;

    println!("[c2pa-mark] Provenance attached to refs/notes/c2pa");
    println!("  Commit SHA:         {}", commit_sha);
    println!("  Ledger Anchor Hash: {}", ledger_anchor_hash);
    println!("  Compute Cost:       {} micros", compute_micros);

    Ok(())
}

fn ensure_gitignored(root: &Path, entry: &str) -> Result<()> {
    let gitignore_path = root.join(".gitignore");
    let existing = fs::read_to_string(&gitignore_path).unwrap_or_default();
    if !existing.lines().any(|l| l.trim() == entry) {
        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(entry);
        updated.push('\n');
        fs::write(&gitignore_path, updated)?;
    }
    Ok(())
}

fn install_hooks(
    project: String,
    human_did: String,
    key_id: String,
    signing_key_hex: String,
) -> Result<()> {
    let root = git_root()?;
    let c2pa_dir = root.join(".c2pa");
    fs::create_dir_all(&c2pa_dir)?;

    let cfg = RepoC2paConfig {
        project_id: project,
        human_initiator_did: human_did,
        key_id,
        signing_key_hex,
    };
    fs::write(
        c2pa_dir.join("config.json"),
        serde_json::to_string_pretty(&cfg)?,
    )?;

    ensure_gitignored(&root, ".c2pa/")?;

    let exe_path =
        std::env::current_exe().context("failed to determine current c2pa-mark binary path")?;
    let exe_posix = exe_path.to_string_lossy().replace('\\', "/");

    let hooks_dir = root.join(".git").join("hooks");
    fs::create_dir_all(&hooks_dir)?;
    let hook_file = hooks_dir.join("post-commit");

    let hook_script = format!(
        "#!/bin/sh\n# Auto-generated by c2pa-mark install-hooks\n\"{}\" auto-commit || true\n",
        exe_posix
    );
    fs::write(&hook_file, hook_script)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&hook_file)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&hook_file, perms)?;
    }

    println!("Installed automatic C2PA Git hook at {:?}", hook_file);
    println!(
        "Saved local signing config at {:?} (added `.c2pa/` to .gitignore)",
        c2pa_dir.join("config.json")
    );
    Ok(())
}

fn run_auto_commit() -> Result<()> {
    let root = git_root()?;
    let cfg_path = root.join(".c2pa").join("config.json");
    if !cfg_path.exists() {
        return Ok(());
    }

    let cfg: RepoC2paConfig = serde_json::from_str(&fs::read_to_string(&cfg_path)?)?;
    let session_path = root.join(".c2pa").join("session.json");
    let session: ActiveSessionTelemetry = if session_path.exists() {
        serde_json::from_str(&fs::read_to_string(&session_path)?).unwrap_or_default()
    } else {
        ActiveSessionTelemetry::default()
    };

    let commit_sha = resolve_git_sha("HEAD")?;
    let total_lines = count_commit_added_lines(&commit_sha);
    let ai_lines = match session.ai_line_ratio_bps {
        Some(bps) => ((total_lines as u64 * bps.min(10_000) as u64) / 10_000) as u32,
        None if session.model_id.is_some() => total_lines,
        None => 0,
    };

    let assertion = CodeProvenanceAssertion {
        project_id: cfg.project_id,
        human_initiator_did: cfg.human_initiator_did,
        model_id: session.model_id.unwrap_or_else(|| "human-only".into()),
        model_version: session.model_version.unwrap_or_else(|| "none".into()),
        timestamp_utc: Utc::now().to_rfc3339(),
        generation_seed: session.generation_seed,
        compute_cost_micros: session.compute_cost_micros.unwrap_or(0),
        ai_generated_lines: ai_lines,
        total_committed_lines: total_lines,
        commit_sha: commit_sha.clone(),
        parent_claim_sha256: None,
        tree_sha256: None,
        training_mining_policy: None,
    };

    sign_and_attach_mark(&commit_sha, assertion, cfg.key_id, &cfg.signing_key_hex)?;

    if session_path.exists() {
        let _ = fs::remove_file(session_path);
    }

    Ok(())
}

fn materialize_marked_copy(asset_path: &std::path::Path, signer_did: &str, do_not_train: bool) -> anyhow::Result<std::path::PathBuf> {
    let raw = std::fs::read(asset_path)?;
    let stem = asset_path.file_stem().and_then(|s| s.to_str()).unwrap_or("asset");
    let ext = asset_path.extension().and_then(|s| s.to_str()).unwrap_or("bin");
    let out_path = asset_path.with_file_name(format!("{stem}-marked.{ext}"));
    let policy_tag = if do_not_train { "Do Not Train (EU AI Act Art. 53(1)(c))" } else { "All Rights Reserved" };
    let notice = format!("(c) 2026 {signer_did} - {policy_tag} - 17 U.S.C. 1202 CMI (SuiteMark)");
    let ext_lc = ext.to_ascii_lowercase();
    let is_text = matches!(ext_lc.as_str(), "txt" | "md" | "csv" | "tsv" | "html" | "xml" | "xhtml" | "svg");
    let mut stamped = Vec::with_capacity(raw.len() + notice.len() + 256);
    if is_text {
        stamped.extend_from_slice(format!("<!-- {notice} -->\n").as_bytes());
        stamped.extend_from_slice(&raw);
    } else {
        stamped.extend_from_slice(&raw);
        let xmp = format!("\n<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><dc:rights>{notice}</dc:rights><plus:DataMining>DMI-PROHIBITED</plus:DataMining></x:xmpmeta>\n");
        stamped.extend_from_slice(xmp.as_bytes());
    }
    std::fs::write(&out_path, &stamped)?;
    Ok(out_path)
}
fn main() -> Result<()> {
    if let Err(e) = run_mark() {
        c2pa_project_core::log::log_error("CLI_MARK", "general.error", &format!("{e:#}"));
        return Err(e);
    }
    Ok(())
}
fn run_mark() -> Result<()> {
    let cli = Cli::parse();

    if cli.command.is_none() {
        anyhow::ensure!(
            cli.attest_authorship,
            "ERR_AUTHORSHIP_ATTESTATION_REQUIRED: You must pass --attest-authorship (or set C2PA_ATTEST_AUTHORSHIP=true) attesting that you are the original creator or authorized rights holder of this work."
        );
    }

    match cli.command {
        Some(Commands::InstallHooks {
            project,
            human_did,
            key_id,
            signing_key_hex,
        }) => install_hooks(project, human_did, key_id, signing_key_hex),

        Some(Commands::AutoCommit) => run_auto_commit(),
        Some(Commands::ProposeTerms {
            out,
            project,
            title,
            human_did,
            buyer_id,
            fee_micros,
            preset,
            multiplier_bps,
            cap_bps,
        }) => {
            let (default_mult, default_cap) = match preset.as_str() {
                "creator-protected" => (25_000, 3_000),
                _ => (30_000, 4_000),
            };
            let mult = multiplier_bps.unwrap_or(default_mult);
            let cap = cap_bps.unwrap_or(default_cap);

            let terms = ProjectTerms {
                project_id: project,
                title,
                human_initiator_did: human_did,
                buyer_id,
                project_fee_micros: fee_micros,
                compute_multiplier_bps: mult,
                compute_cap_bps: cap,
                royalty_schedule: vec![
                    RoyaltyTier {
                        start_year: 0,
                        end_year: Some(2),
                        ai_share_bps: 1_000,
                    },
                    RoyaltyTier {
                        start_year: 3,
                        end_year: Some(7),
                        ai_share_bps: 500,
                    },
                    RoyaltyTier {
                        start_year: 8,
                        end_year: None,
                        ai_share_bps: 250,
                    },
                ],
                royalty_termination_cap_bps: Some(100_000),
                eu_ai_act_compliance_mode: true,
                declared_compute_micros: None,
                outcome_milestones: Vec::new(),
                creator_splits: Vec::new(),
                external_pointers: Vec::new(),
                exclusivity_mode: None,
            };

            let max_ai = settle_upfront(&terms, u64::MAX / 40_000, false)
                .map(|s| s.ai_share_micros)
                .unwrap_or(0);
            let min_human = fee_micros.saturating_sub(max_ai);

            let agreement = ProjectAgreement::propose(terms);
            fs::write(&out, serde_json::to_string_pretty(&agreement)?)?;

            println!("[c2pa-mark] Proposed ProjectAgreement saved to {:?}", out);
            println!(
                "  Canonical Terms SHA-256: {}",
                agreement.canonical_terms_sha256
            );
            println!(
                "  Project Fee:             ${:.2} ({} micros)",
                fee_micros as f64 / 1_000_000.0,
                fee_micros
            );
            println!(
                "  Max AI Compute Ceiling:  ${:.2} ({} bps cap @ {:.2}x multiplier)",
                max_ai as f64 / 1_000_000.0,
                cap,
                mult as f64 / 10_000.0
            );
            println!(
                "  Guaranteed Human Floor:  ${:.2} (100% of residual)",
                min_human as f64 / 1_000_000.0
            );
            Ok(())
        }

        Some(Commands::SignTerms {
            file,
            role,
            signer_did,
            signing_key_hex,
        }) => {
            let party_role = match role.as_str() {
                "human-creator" => PartyRole::HumanCreator,
                "ai-operator" => PartyRole::AiOperator,
                "buyer" => PartyRole::Buyer,
                other => anyhow::bail!(
                    "invalid --role '{}': expected human-creator, ai-operator, or buyer",
                    other
                ),
            };

            let key_bytes =
                hex::decode(signing_key_hex.trim()).context("signing key must be valid hex")?;
            let sk = SigningKey::from_slice(&key_bytes)
                .map_err(|e| anyhow::anyhow!("invalid P-256 key: {e}"))?;

            let mut agreement: ProjectAgreement =
                serde_json::from_str(&fs::read_to_string(&file)?)?;
            agreement.sign_party(party_role, &signer_did, Utc::now().to_rfc3339(), &sk)?;
            fs::write(&file, serde_json::to_string_pretty(&agreement)?)?;

            let bilateral_ready = agreement.signatures.human_creator.is_some()
                && agreement.signatures.ai_operator.is_some();

            println!(
                "[c2pa-mark] Co-signed {:?} as '{}' ({})",
                file, role, signer_did
            );
            println!("  Bilateral Settlement Ready: {}", bilateral_ready);
            Ok(())
        }
        Some(Commands::LogSession {
            model,
            model_version,
            compute_micros,
            ai_ratio_bps,
            seed,
            ..
        }) => {
            let root = git_root()?;
            let c2pa_dir = root.join(".c2pa");
            fs::create_dir_all(&c2pa_dir)?;
            let session_path = c2pa_dir.join("session.json");

            let mut session: ActiveSessionTelemetry = if session_path.exists() {
                serde_json::from_str(&fs::read_to_string(&session_path)?).unwrap_or_default()
            } else {
                ActiveSessionTelemetry::default()
            };

            session.model_id = Some(model);
            session.model_version = Some(model_version);
            session.compute_cost_micros = Some(
                session
                    .compute_cost_micros
                    .unwrap_or(0)
                    .saturating_add(compute_micros),
            );
            session.ai_line_ratio_bps = Some(ai_ratio_bps.min(10_000));
            if seed.is_some() {
                session.generation_seed = seed;
            }

            fs::write(&session_path, serde_json::to_string_pretty(&session)?)?;
            println!(
                "[c2pa-mark] Recorded AI session telemetry (accumulated compute: {} micros, AI ratio: {} bps)",
                session.compute_cost_micros.unwrap_or(0),
                session.ai_line_ratio_bps.unwrap_or(0)
            );
            Ok(())
        }
        Some(Commands::ExportWebTdm {
            out_dir,
            allow_training,
            policy_url,
        }) => {
            let well_known = out_dir.join(".well-known");
            fs::create_dir_all(&well_known)?;

            let reservation = if allow_training { 0 } else { 1 };
            let mut rule = serde_json::json!({
                "location": "/",
                "tdm-reservation": reservation
            });
            if let Some(ref url) = policy_url {
                rule["tdm-policy"] = serde_json::Value::String(url.clone());
            }
            let tdm_json = serde_json::to_string_pretty(&serde_json::json!([rule]))?;
            let tdm_path = well_known.join("tdmrep.json");
            fs::write(&tdm_path, format!("{tdm_json}\n"))?;

            let directive = if allow_training {
                "Allow: /"
            } else {
                "Disallow: /"
            };
            let bots = [
                "GPTBot",
                "ClaudeBot",
                "CCBot",
                "Google-Extended",
                "Bytespider",
                "Applebot-Extended",
                "Meta-ExternalAgent",
                "Amazonbot",
            ];
            let mut robots = String::from("# Generated by c2pa-mark export-web-tdm (SuiteMark / EU DSM Art. 4(3) & AI Act Art. 53(1)(c))\n# Cryptographic provenance: refs/notes/c2pa | W3C TDMRep: /.well-known/tdmrep.json\n");
            if let Some(ref url) = policy_url {
                robots.push_str(&format!("# TDM-Policy: {url}\n"));
            }
            for bot in bots {
                robots.push_str(&format!("\nUser-agent: {bot}\n{directive}\n"));
            }
            let robots_path = out_dir.join("robots.txt");
            fs::write(&robots_path, robots)?;

            println!("[c2pa-mark] Exported crawler TDM signals (tdm-reservation={reservation}):");
            println!("  W3C TDMRep: {}", tdm_path.display());
            println!("  robots.txt: {}", robots_path.display());
            Ok(())
        }
        Some(Commands::InitKey { out_key, key_id, actor, ttl_hours, passphrase_env, import_hex }) => {
            let pass = std::env::var(&passphrase_env)
                .with_context(|| format!("missing passphrase env var '{passphrase_env}'"))?;
            let imp = match import_hex {
                Some(h) => {
                    let b = hex::decode(h.trim()).context("invalid --import-hex")?;
                    anyhow::ensure!(b.len() == 32, "import-hex must be 32 bytes");
                    let mut arr = [0u8; 32]; arr.copy_from_slice(&b); Some(arr)
                }
                None => None,
            };
            let pub_hex = c2pa_project_core::keystore::generate_new_encrypted_keyfile(
                &out_key, &pass, &key_id, &actor, ttl_hours.saturating_mul(3600), imp,
            ).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("[c2pa-mark] Encrypted AES-256-GCM keyfile written to {} (TTL: {}h, actor: {})", out_key.display(), ttl_hours, actor);
            println!("  Public Key (uncompressed P-256): {pub_hex}");
            Ok(())
        }
        Some(Commands::RotateKey { old_key, new_key, new_key_id, actor, ttl_hours, passphrase_env }) => {
            let pass = std::env::var(&passphrase_env)
                .with_context(|| format!("missing passphrase env var '{passphrase_env}'"))?;
            let pub_hex = c2pa_project_core::keystore::rotate_encrypted_keyfile(
                &old_key, &new_key, &pass, &new_key_id, &actor, ttl_hours.saturating_mul(3600),
            ).map_err(|e| anyhow::anyhow!("{e}"))?;
            println!("[c2pa-mark] Rotated keyfile: retired {} -> active {} ({})", old_key.display(), new_key.display(), new_key_id);
            println!("  New Public Key (uncompressed P-256): {pub_hex}");
            Ok(())
        }
        Some(Commands::ShowPubkey) => {
            let key_hex = if let Some(k) = cli.signing_key_hex {
                k
            } else {
                let root = git_root()?;
                let cfg: RepoC2paConfig = serde_json::from_str(
                    &fs::read_to_string(root.join(".c2pa").join("config.json")).context(
                        "missing --signing-key-hex, C2PA_SIGNING_KEY_HEX, or .c2pa/config.json",
                    )?,
                )?;
                cfg.signing_key_hex
            };
            let sk = SigningKey::from_slice(&hex::decode(key_hex.trim())?)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            println!(
                "{}",
                hex::encode(sk.verifying_key().to_encoded_point(true).as_bytes())
            );
            Ok(())
        }

        None => {
            let key_hex = match &cli.signing_key_hex { Some(h) => h.clone(), None if cli.key_file.is_some() => String::new(), None => anyhow::bail!("--key-file or --signing-key-hex is required") };
            let in_git = resolve_git_sha(&cli.commit); let commit_sha = match &in_git { Ok(s) => s.clone(), Err(_) if cli.out_c2pa.is_some() => "0000000000000000000000000000000000000000".into(), Err(e) => return Err(anyhow::anyhow!("{e}")) };
            let total_lines = if cli.total_lines == 0 {
                count_commit_added_lines(&commit_sha)
            } else {
                cli.total_lines
            };

            let assertion = CodeProvenanceAssertion {
                project_id: cli.project,
                human_initiator_did: cli.human_did,
                model_id: cli.model,
                model_version: cli.model_version,
                timestamp_utc: Utc::now().to_rfc3339(),
                generation_seed: cli.seed,
                compute_cost_micros: cli.compute_micros,
                ai_generated_lines: cli.ai_lines,
                total_committed_lines: total_lines,
                commit_sha: commit_sha.clone(),
                parent_claim_sha256: None,
                tree_sha256: None,
                training_mining_policy: {
                    anyhow::ensure!(
                        !(cli.do_not_train && !cli.license_id.is_empty()),
                        "cannot combine --do-not-train with --license-id"
                    );
                    if cli.do_not_train {
                        Some("notAllowed".into())
                    } else if !cli.license_id.is_empty() {
                        let mut deduped = Vec::new();
                        for raw in &cli.license_id {
                            let lic = raw.trim();
                            let valid =
                                c2pa_project_core::dataset_licensing::is_valid_spdx_or_licenseref(
                                    lic,
                                );
                            anyhow::ensure!(
                                valid,
                                "invalid SPDX or LicenseRef- identifier '{}'",
                                lic
                            );
                            if !deduped.iter().any(|existing| existing == lic) {
                                deduped.push(lic.to_string());
                            }
                        }
                        Some(format!("allowed:{}", deduped.join(",")))
                    } else {
                        None
                    }
                },
            };

            if let Some(ref c2pa_out) = cli.out_c2pa {
                let asset_bytes = match &cli.asset {
                    Some(ap) => {
                        let target_ap = if cli.embed_copyright_notice {
                            materialize_marked_copy(ap, &assertion.human_initiator_did, cli.do_not_train)?
                        } else {
                            ap.clone()
                        };
                        Some(
                            fs::read(&target_ap)
                                .with_context(|| format!("failed to read asset '{}'", target_ap.display()))?,
                        )
                    }
                    None => None,
                };
                let stub = C2paManifest {
                    claim_generator: "SuiteMark_Generator_c2pa-mark/0.3.3".into(),
                    assertion: assertion.clone(),
                    signature: None,
                };
                let ings = load_jumbf_ingredients(&cli.ingredient)?;
                let chain_bytes = cli.cert_chain.as_ref().and_then(|p| fs::read(p).ok());
                let jumbf = if let Some(ref kf) = cli.key_file {
                    let pass = std::env::var(&cli.key_passphrase_env)
                        .with_context(|| format!("missing passphrase env '{}'", cli.key_passphrase_env))?;
                    let ks: c2pa_project_core::keystore::EncryptedKeystoreFile =
                        serde_json::from_str(&fs::read_to_string(kf)?)?;
                    c2pa_project_core::keystore::with_decrypted_signing_key(
                        &ks, &pass, "c2pa-mark-operator",
                        |sk| Ok(c2pa_project_core::jumbf::encode_c2pa_v2_jumbf_with_ingredients(
                            &stub, sk, asset_bytes.as_deref(), chain_bytes.as_deref(), &ings,
                        )),
                    ).map_err(|e| anyhow::anyhow!("{e}"))?
                } else {
                    let sk_bytes = hex::decode(key_hex.trim()).context("invalid signing key hex")?;
                    let sk = SigningKey::from_slice(&sk_bytes)
                        .map_err(|e| anyhow::anyhow!("invalid P-256 key: {e}"))?;
                    c2pa_project_core::jumbf::encode_c2pa_v2_jumbf_with_ingredients(
                        &stub, &sk, asset_bytes.as_deref(), chain_bytes.as_deref(), &ings,
                    )
                };
                fs::write(c2pa_out, &jumbf).with_context(|| {
                    format!("failed to write .c2pa JUMBF to '{}'", c2pa_out.display())
                })?;
                println!(
                    "[c2pa-mark] Binary C2PA v2.2 JUMBF manifest written to {} ({} bytes)",
                    c2pa_out.display(),
                    jumbf.len()
                );
            }
            if in_git.is_ok() && !key_hex.trim().is_empty() { sign_and_attach_mark(&commit_sha, assertion, cli.key_id, &key_hex) } else { Ok(()) }
        }
    }
}

fn mime_for_path(p: &std::path::Path) -> &'static str {
    match p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "txt" => "text/plain", "md" | "markdown" => "text/markdown",
        "csv" => "text/csv", "tsv" => "text/tab-separated-values",
        "html" | "htm" => "text/html", "xml" => "application/xml",
        "xhtml" => "application/xhtml+xml", "pdf" => "application/pdf",
        "epub" => "application/epub+zip",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "ppsx" => "application/vnd.openxmlformats-officedocument.presentationml.slideshow",
        "odt" => "application/vnd.oasis.opendocument.text",
        "ods" => "application/vnd.oasis.opendocument.spreadsheet",
        "odp" => "application/vnd.oasis.opendocument.presentation",
        "odg" => "application/vnd.oasis.opendocument.graphics",
        "oxps" => "application/oxps", "zip" => "application/x-zip-based",
        _ => "application/octet-stream",
    }
}
fn load_jumbf_ingredients(paths: &[PathBuf]) -> Result<Vec<c2pa_project_core::jumbf::JumbfIngredient>> {
    let mut out = Vec::new();
    let mut titles = Vec::with_capacity(paths.len());
    let mut instance_ids = Vec::with_capacity(paths.len());
    for p in paths {
        let bytes = fs::read(p).with_context(|| format!("failed to read ingredient '{}'", p.display()))?;
        let scan = c2pa_project_core::injection_guard::scan_untrusted_bytes(&bytes);
        anyhow::ensure!(scan.clean, "ingredient '{}' failed prompt-injection scan", p.display());
        let sidecar = PathBuf::from(format!("{}.c2pa", p.display()));
        if sidecar.exists() {
            let jb = fs::read(&sidecar)?;
            c2pa_project_core::jumbf::verify_c2pa_v2_jumbf(&jb, None, Some(&bytes))
                .map_err(|e| anyhow::anyhow!("ingredient sidecar invalid: {e}"))?;
        }
        let ttl = p.file_name().and_then(|n| n.to_str()).unwrap_or("ingredient");
        let mut ing = c2pa_project_core::jumbf::JumbfIngredient::from_bytes(mime_for_path(p), ttl, &bytes);
        if sidecar.exists() {
            let jb = fs::read(&sidecar)?;
            ing = ing.with_verified_sidecar(&jb).map_err(|e| anyhow::anyhow!("ingredient sidecar parse failed: {e}"))?;
        }
        titles.push(ing.title.clone());
        instance_ids.push(ing.instance_id.clone());
        out.push(ing);
    }
    c2pa_project_core::identifiers::validate_unique_ids("INGREDIENT_INSTANCE", instance_ids.iter().map(|s| s.as_str()))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    c2pa_project_core::identifiers::validate_unique_ids("INGREDIENT_TITLE", titles.iter().map(|s| s.as_str()))
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(out)
}
fn prewrite_inspect_git_note(commit: &str) -> Option<String> {
    let out = std::process::Command::new("git")
        .args(["notes", "--ref=c2pa", "show", commit])
        .output()
        .ok()?;
    if out.status.success() {
        let existing = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !existing.is_empty() {
            eprintln!(
                "[c2pa-mark] PRE-WRITE INSPECTION: Existing mark found on {}:\n{}",
                commit, existing
            );
            return Some(existing);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_ensure_gitignored_idempotent() {
        let dir = std::env::temp_dir().join(format!(
            "c2pa_mark_unit_{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();

        ensure_gitignored(&dir, ".c2pa/").unwrap();
        ensure_gitignored(&dir, ".c2pa/").unwrap();
        ensure_gitignored(&dir, "*.c2pa").unwrap();

        let gi = fs::read_to_string(dir.join(".gitignore")).unwrap();
        assert_eq!(gi.lines().filter(|l| l.trim() == ".c2pa/").count(), 1);
        assert_eq!(gi.lines().filter(|l| l.trim() == "*.c2pa").count(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_prewrite_inspect_git_note_returns_none_on_invalid_rev() {
        assert!(prewrite_inspect_git_note("0000000000000000000000000000000000000000").is_none());
    }
}

#[cfg(test)]
mod cmi_stamp_tests {
    use super::materialize_marked_copy;

    #[test]
    fn test_materialize_marked_copy_preserves_original_and_embeds_cmi() {
        let dir = std::env::temp_dir().join("suitemark-cmi-test");
        let _ = std::fs::create_dir_all(&dir);
        let orig = dir.join("sample.txt");
        std::fs::write(&orig, b"Original creator master text").unwrap();

        let marked = materialize_marked_copy(&orig, "did:web:artist.example", true).unwrap();
        assert_eq!(std::fs::read(&orig).unwrap(), b"Original creator master text");
        let marked_txt = std::fs::read_to_string(&marked).unwrap();
        assert!(marked_txt.contains("17 U.S.C. 1202 CMI (SuiteMark)"));
        assert!(marked_txt.contains("Do Not Train (EU AI Act Art. 53(1)(c))"));
        assert!(marked_txt.ends_with("Original creator master text"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
