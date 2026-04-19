//! Multi-guest SP1 Hypercube benchmark harness.
//!
//! Loads a named guest ELF, feeds it a block blob via the SP1 hint stream,
//! runs execute mode, and prints cycle/syscall/prover-gas numbers. Starts as
//! a smoke test for the zig-evm guest; extended in later units to cover
//! zilk_core and RSP on the same block for head-to-head comparison.

use clap::Parser;
use eyre::{eyre, Context, Result};
use sp1_sdk::{Elf, Prover, ProverClient, SP1Stdin};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Parser, Debug)]
#[command(
    name = "multi_bench_hypercube",
    about = "Run an SP1 Hypercube guest ELF on a block blob and report cycles."
)]
struct Args {
    /// Which guest to run. For now only `zigevm` is wired; `zilk_core` and
    /// `rsp` land in later units.
    #[arg(long, default_value = "zigevm")]
    guest: String,

    /// Path to the guest's ELF file. Defaults per --guest.
    #[arg(long)]
    elf: Option<PathBuf>,

    /// Path to the block blob on disk. Fed to the guest as a single SP1 hint
    /// element for zig-evm (via `stdin.write_slice`), or as `(bool, bytes)`
    /// for zilk_core (via `stdin.write(false); stdin.write_slice(...)`).
    #[arg(long)]
    blob: PathBuf,

    /// Emit a JSON record to this path in addition to stdout.
    #[arg(long)]
    record: Option<PathBuf>,
}

/// Default ELF path per guest. Assumes the standard repo layout:
///   zig-evm/zig-out/bin/evm_guest
///   zilkworm/prover/guest_hypercube/build/z6m_guest.elf
fn default_elf_for(guest: &str) -> Result<PathBuf> {
    let here = std::env::var("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."));
    match guest {
        "zigevm" => {
            // zilkworm/prover/multi_bench_hypercube -> zilkworm/prover -> zilkworm -> <workspace>
            // zig-evm is a sibling of zilkworm.
            let p = here
                .join("../..")
                .join("..")
                .join("zig-evm")
                .join("zig-out")
                .join("bin")
                .join("evm_guest");
            Ok(p.canonicalize()
                .wrap_err_with(|| format!("zig-evm ELF not found at {}", p.display()))?)
        }
        "zilk_core" => {
            let p = here
                .join("..")
                .join("guest_hypercube")
                .join("build")
                .join("z6m_guest.elf");
            Ok(p.canonicalize()
                .wrap_err_with(|| format!("zilk_core ELF not found at {}", p.display()))?)
        }
        other => Err(eyre!("unknown guest {other}; try zigevm or zilk_core")),
    }
}

/// Build the SP1 stdin that a given guest expects for a block blob.
fn build_stdin(guest: &str, blob: &[u8]) -> SP1Stdin {
    let mut stdin = SP1Stdin::new();
    match guest {
        "zigevm" => {
            // zig-evm's guest reads a single hint element via sp1HintLen/sp1HintRead.
            stdin.write_slice(blob);
        }
        "zilk_core" => {
            // zilkworm's guest reads (is_test: bool, input: Vec<u8>).
            stdin.write(&false);
            stdin.write_slice(blob);
        }
        _ => {
            stdin.write_slice(blob);
        }
    }
    stdin
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let args = Args::parse();

    let elf_path = match &args.elf {
        Some(p) => p.clone(),
        None => default_elf_for(&args.guest)?,
    };
    println!(
        "guest={} elf={} blob={}",
        args.guest,
        elf_path.display(),
        args.blob.display()
    );

    let elf_bytes = fs::read(&elf_path)
        .wrap_err_with(|| format!("failed to read ELF at {}", elf_path.display()))?;
    let blob = fs::read(&args.blob)
        .wrap_err_with(|| format!("failed to read blob at {}", args.blob.display()))?;
    println!("elf.len={} blob.len={}", elf_bytes.len(), blob.len());

    let elf: Elf = Elf::from(elf_bytes);
    let stdin = build_stdin(&args.guest, &blob);

    let client = ProverClient::builder().cpu().build().await;
    let t0 = Instant::now();
    let (public_values, report) = client
        .execute(elf, stdin)
        .await
        .map_err(|e| eyre!("SP1 execute failed: {e}"))?;
    let wall = t0.elapsed();

    let cycles = report.total_instruction_count();
    let syscalls = report.total_syscall_count();
    let prover_gas = report.gas().unwrap_or(0);
    let exit_code = report.exit_code;

    println!("---");
    println!("cycles         = {cycles}");
    println!("syscalls       = {syscalls}");
    println!("prover_gas     = {prover_gas}");
    println!("exit_code      = {exit_code}");
    println!("wall_ms        = {}", wall.as_millis());
    println!("public_values  = {} bytes", public_values.as_slice().len());
    if !public_values.as_slice().is_empty() {
        println!("public_values_hex = 0x{}", hex::encode(public_values.as_slice()));
    }

    if let Some(record_path) = args.record {
        let record = serde_json::json!({
            "ts": chrono::Utc::now().to_rfc3339(),
            "guest": args.guest,
            "elf": elf_path.display().to_string(),
            "blob": args.blob.display().to_string(),
            "blob_bytes": blob.len(),
            "cycles": cycles,
            "syscalls": syscalls,
            "prover_gas": prover_gas,
            "exit_code": exit_code,
            "wall_ms": wall.as_millis(),
            "public_values_hex": format!("0x{}", hex::encode(public_values.as_slice())),
        });
        let line = serde_json::to_string(&record)? + "\n";
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&record_path)
            .wrap_err_with(|| format!("failed to open {}", record_path.display()))?;
        f.write_all(line.as_bytes())?;
        eprintln!("appended record to {}", record_path.display());
    }

    Ok(())
}
