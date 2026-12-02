//! Small CLI tool for testing `sopdu-engine` directly.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{mpsc, Arc};
use std::thread;

use sopdu_engine::{
    default_config_path, init_file_logging, EngineConfig, PeParseOutcome, QuarantineVault,
    ScanControl, ScanMode, ScanProgressEvent, Scanner, SignatureDb, YaraEngine,
};

fn print_usage() {
    eprintln!(
        "Sopdu Engine CLI — Guardian of your frontier.\n\n\
         USAGE:\n  \
           sopdu-cli scan quick [--quarantine]\n  \
           sopdu-cli scan full [--quarantine]\n  \
           sopdu-cli scan custom <path>... [--quarantine]\n  \
           sopdu-cli inspect <file-path>\n  \
           sopdu-cli import-mb <hash-list-or-csv-path>\n  \
           sopdu-cli quarantine list\n  \
           sopdu-cli quarantine restore <id>\n  \
           sopdu-cli quarantine delete <id>"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::FAILURE;
    }

    let config = match EngineConfig::load_from(&default_config_path()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to load config: {e}");
            EngineConfig::default()
        }
    };

    let _log_guard = init_file_logging(&config.log_dir).ok();

    match args[0].as_str() {
        "scan" => run_scan(&args[1..], config),
        "inspect" => run_inspect(&args[1..], config),
        "import-mb" => run_import(&args[1..], config),
        "quarantine" => run_quarantine(&args[1..], config),
        _ => {
            print_usage();
            ExitCode::FAILURE
        }
    }
}

fn run_scan(args: &[String], config: EngineConfig) -> ExitCode {
    if args.is_empty() {
        print_usage();
        return ExitCode::FAILURE;
    }

    let auto_quarantine = args.iter().any(|a| a == "--quarantine");
    let mode = match args[0].as_str() {
        "quick" => ScanMode::Quick,
        "full" => ScanMode::Full,
        "custom" => {
            let paths: Vec<PathBuf> = args[1..]
                .iter()
                .filter(|a| *a != "--quarantine")
                .map(PathBuf::from)
                .collect();
            if paths.is_empty() {
                eprintln!("Custom scan requires at least one path.");
                return ExitCode::FAILURE;
            }
            ScanMode::Custom(paths)
        }
        _ => {
            print_usage();
            return ExitCode::FAILURE;
        }
    };

    let db = match SignatureDb::load_or_bundled(&config.signature_db_path) {
        Ok(db) => Arc::new(db),
        Err(e) => {
            eprintln!("Failed to load signature DB: {e}");
            return ExitCode::FAILURE;
        }
    };
    println!("Loaded {} signatures.", db.len());

    let (tx, rx) = mpsc::channel();
    let progress_thread = thread::spawn(move || {
        for ev in rx {
            match ev {
                ScanProgressEvent::Started { mode, total_files } => {
                    println!("Scan started ({mode:?}): {total_files} candidate files.");
                }
                ScanProgressEvent::ThreatDetected(t) => {
                    println!(
                        "[THREAT score={}/100] {} -> {} (sha256: {})",
                        t.risk_score,
                        t.threat_name,
                        t.path.display(),
                        t.sha256
                    );
                }
                ScanProgressEvent::Completed(summary) => {
                    println!(
                        "Scan complete in {} ms: {} scanned, {} skipped, {} threats found.",
                        summary.duration_ms,
                        summary.scanned_files,
                        summary.skipped_files,
                        summary.threats.len()
                    );
                }
                _ => {}
            }
        }
    });

    let mut scanner = Scanner::new(db, config.clone());
    if let Ok(yara) = YaraEngine::from_rules_dir(&config.rules_dir) {
        println!("Loaded {} YARA rule file(s).", yara.rule_files_loaded());
        scanner = scanner.with_yara(Arc::new(yara));
    }
    let control = ScanControl::new();
    let summary = match scanner.scan(mode, &control, Some(&tx)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Scan failed: {e}");
            drop(tx);
            let _ = progress_thread.join();
            return ExitCode::FAILURE;
        }
    };
    drop(tx);
    let _ = progress_thread.join();

    if auto_quarantine && !summary.threats.is_empty() {
        match QuarantineVault::new(&config.quarantine_dir) {
            Ok(vault) => {
                for threat in &summary.threats {
                    match vault.quarantine_file(&threat.path, &threat.threat_name) {
                        Ok(meta) => println!("Quarantined {} (id: {})", meta.original_path.display(), meta.id),
                        Err(e) => eprintln!("Failed to quarantine {}: {e}", threat.path.display()),
                    }
                }
            }
            Err(e) => eprintln!("Failed to open quarantine vault: {e}"),
        }
    }

    if summary.threats.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn run_inspect(args: &[String], config: EngineConfig) -> ExitCode {
    let Some(target) = args.first() else {
        print_usage();
        return ExitCode::FAILURE;
    };
    let db = match SignatureDb::load_or_bundled(&config.signature_db_path) {
        Ok(db) => Arc::new(db),
        Err(e) => {
            eprintln!("Failed to load signature DB: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut scanner = Scanner::new(db, config.clone());
    if let Ok(yara) = YaraEngine::from_rules_dir(&config.rules_dir) {
        scanner = scanner.with_yara(Arc::new(yara));
    }
    match scanner.assess_file(&PathBuf::from(target)) {
        Ok(a) => {
            println!("File:       {}", a.path.display());
            println!("Size:       {} bytes", a.size_bytes);
            println!("SHA-256:    {}", a.sha256);
            println!("Risk Score: {}/100", a.risk_score);
            if a.reasons.is_empty() {
                println!("Reasons:    None (benign)");
            } else {
                println!("Reasons:");
                for r in &a.reasons {
                    println!("  - {r}");
                }
            }
            if let PeParseOutcome::Analyzed(pe) = &a.pe_outcome {
                println!(
                    "PE Info:    64bit={}, dll={}, imports={}, max_entropy={:.2}, sig={:?}",
                    pe.is_64bit, pe.is_dll, pe.total_imports, pe.max_entropy, pe.signature_status
                );
                for sec in &pe.sections {
                    println!(
                        "  Section {:<10} raw={} virt={} entropy={:.2}",
                        sec.name.trim_end_matches('\0'),
                        sec.raw_size,
                        sec.virtual_size,
                        sec.entropy
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Inspect failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_import(args: &[String], config: EngineConfig) -> ExitCode {
    let Some(import_path) = args.first() else {
        print_usage();
        return ExitCode::FAILURE;
    };
    let mut db = match SignatureDb::load_or_bundled(&config.signature_db_path) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("Failed to load signature DB: {e}");
            return ExitCode::FAILURE;
        }
    };
    match db.import_malwarebazaar_file(&PathBuf::from(import_path)) {
        Ok(stats) => {
            if let Err(e) = db.save_to_file(&config.signature_db_path) {
                eprintln!("Failed to save signature DB: {e}");
                return ExitCode::FAILURE;
            }
            println!(
                "Imported {} new hashes ({} duplicates, {} invalid skipped). Total: {}.",
                stats.imported,
                stats.duplicates,
                stats.skipped_invalid,
                db.len()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Import failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_quarantine(args: &[String], config: EngineConfig) -> ExitCode {
    if args.is_empty() {
        print_usage();
        return ExitCode::FAILURE;
    }
    let vault = match QuarantineVault::new(&config.quarantine_dir) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Failed to open quarantine vault: {e}");
            return ExitCode::FAILURE;
        }
    };

    match args[0].as_str() {
        "list" => match vault.list() {
            Ok(items) => {
                if items.is_empty() {
                    println!("Quarantine is empty.");
                } else {
                    for item in items {
                        println!(
                            "{} | {} | {} | {}",
                            item.id,
                            item.threat_name,
                            item.quarantined_at,
                            item.original_path.display()
                        );
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Failed to list quarantine: {e}");
                ExitCode::FAILURE
            }
        },
        "restore" => {
            let Some(id) = args.get(1) else {
                print_usage();
                return ExitCode::FAILURE;
            };
            match vault.restore(id) {
                Ok(path) => {
                    println!("Restored to {}", path.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Restore failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "delete" => {
            let Some(id) = args.get(1) else {
                print_usage();
                return ExitCode::FAILURE;
            };
            match vault.delete_permanent(id) {
                Ok(()) => {
                    println!("Permanently deleted {id}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Delete failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            print_usage();
            ExitCode::FAILURE
        }
    }
}
