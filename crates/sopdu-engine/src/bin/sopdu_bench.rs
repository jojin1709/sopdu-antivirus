//! Performance benchmark binary for `sopdu-engine` (runs on stable Rust).
//!
//! Usage: `cargo run --release -p sopdu-engine --bin sopdu-bench`

use std::fs;
use std::sync::Arc;
use std::time::Instant;

use sopdu_engine::{
    analyze_pe, sha256_bytes, EngineConfig, ScanControl, ScanMode, Scanner, SignatureDb,
    YaraEngine,
};

fn main() {
    println!("Sopdu Engine Performance Benchmark");
    println!("==================================");

    // 1. SHA-256 throughput (64 MiB in-memory)
    let buf = vec![0x42u8; 1024 * 1024];
    let t0 = Instant::now();
    for _ in 0..64 {
        let _ = std::hint::black_box(sha256_bytes(&buf));
    }
    let sha_secs = t0.elapsed().as_secs_f64();
    println!(
        "SHA-256 (64 MiB):       {:.2} ms ({:.1} MB/s)",
        sha_secs * 1000.0,
        64.0 / sha_secs
    );

    // 2. YARA-X scan throughput (32 MiB)
    let yara = YaraEngine::from_source(
        r#"
        rule Bench_Rule {
            strings:
                $a = "SOPDU-BENCH-NEEDLE-12345"
                $b = "powershell -EncodedCommand" nocase
            condition:
                $a or $b
        }
        "#,
    )
    .expect("compile yara");
    let t1 = Instant::now();
    for _ in 0..32 {
        let _ = std::hint::black_box(yara.scan_bytes(&buf).expect("yara scan"));
    }
    let yara_secs = t1.elapsed().as_secs_f64();
    println!(
        "YARA-X (32 MiB):        {:.2} ms ({:.1} MB/s)",
        yara_secs * 1000.0,
        32.0 / yara_secs
    );

    // 3. PE analysis on current executable (500 iterations)
    if let Ok(exe_path) = std::env::current_exe() {
        if let Ok(exe_bytes) = fs::read(exe_path) {
            let t2 = Instant::now();
            for _ in 0..500 {
                let _ = std::hint::black_box(analyze_pe(&exe_bytes));
            }
            let pe_secs = t2.elapsed().as_secs_f64();
            println!(
                "PE Analysis (500x):     {:.2} ms ({:.0} files/s)",
                pe_secs * 1000.0,
                500.0 / pe_secs
            );
        }
    }

    // 4. Full Scanner::scan over 250 synthetic files (4 KiB each = 1 MiB)
    let bench_dir = std::env::temp_dir().join("sopdu_bench_tree");
    let _ = fs::remove_dir_all(&bench_dir);
    if fs::create_dir_all(&bench_dir).is_ok() {
        let payload = vec![0x55u8; 4096];
        for i in 0..250 {
            let _ = fs::write(bench_dir.join(format!("sample_{i}.dat")), &payload);
        }

        let db = Arc::new(SignatureDb::from_bundled().expect("bundled db"));
        let scanner = Scanner::new(db, EngineConfig::default()).with_yara(Arc::new(yara));
        let control = ScanControl::new();

        let t3 = Instant::now();
        let summary = scanner
            .scan(ScanMode::Custom(vec![bench_dir.clone()]), &control, None)
            .expect("scan");
        let scan_secs = t3.elapsed().as_secs_f64();
        println!(
            "Full Scan (250 files):  {:.2} ms ({:.0} files/s)",
            scan_secs * 1000.0,
            summary.scanned_files as f64 / scan_secs.max(0.0001)
        );
        let _ = fs::remove_dir_all(&bench_dir);
    }
}
