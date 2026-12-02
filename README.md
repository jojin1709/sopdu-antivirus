# Sopdu

> **Guardian of your frontier.**  
> **Developer:** JOJIN JOHN

Sopdu is a defensive Windows 10/11 (x64) antivirus built in Rust with a clean, unprivileged Slint desktop interface and a privileged Windows Service (`SYSTEM`) owning the scan engine, YARA-X ruleset, encrypted quarantine, and real-time protection.

---

## Architecture

| Crate / Path | Role | Privilege |
| :--- | :--- | :--- |
| `crates/sopdu-ipc` | Shared `serde` message types & framing for named-pipe IPC | Shared library |
| `crates/sopdu-engine` | Panic-free scan engine, `yara-x` evaluation, config, AES-GCM quarantine | Library |
| `crates/sopdu-service` | Windows Service owning the engine, named-pipe server, and real-time watcher | `SYSTEM` (Service) |
| `crates/sopdu-ui` | Slint desktop application (Dashboard, Scan, Protection, Quarantine, History, Tools, Settings) | Standard User (no admin) |
| `rules/` | Defensive `.yar` rules compiled by `yara-x` | Data |

### Core Principles
- **Separation of Privilege:** `sopdu-ui` talks to `sopdu-service` strictly over a Windows named pipe using `sopdu-ipc`. Closing the UI never stops protection.
- **Panic-Free Engine:** No `unwrap()` on file parsing; all I/O and parsing errors return `Result`. Corrupt, locked, and oversized files are handled gracefully with bounded reads.
- **Encrypted Quarantine:** Quarantined files are isolated in `ProgramData\Sopdu\quarantine`, encrypted with AES-GCM, stripped of execute rights, and tracked with JSON metadata for restore or permanent deletion.
- **Observability & Config:** Structured logging via `tracing` to `ProgramData\Sopdu\logs`, configuration and exclusions in `ProgramData\Sopdu\config.toml`.

---

## Roadmap

- [x] **Phase 0 — Workspace Scaffolding & Roadmap**
  - Cargo workspace (`Cargo.toml`), crate skeletons (`sopdu-ipc`, `sopdu-engine`, `sopdu-service`, `sopdu-ui`), `rules/` directory, `README.md`, and `PLAN.md`.
- [x] **Phase 1 — Core Scan Engine, Signature DB, Quarantine & CLI**
  - Bounded/panic-free SHA-256 hasher and symlink-safe file walker (`Quick`, `Full`, `Custom` modes).
  - Sorted SHA-256 signature database with bundled EICAR sample DB and MalwareBazaar (`full_sha256.txt` & CSV) importer.
  - Multi-threaded `Scanner` with `mpsc` progress events and pause/resume/cancel controls.
  - AES-256-GCM encrypted `QuarantineVault` with execute-right stripping, JSON metadata sidecars, restore (SHA-256 verified), and permanent delete.
  - `ProgramData\Sopdu\config.toml` + exclusions and `tracing` daily rolling logs to `ProgramData\Sopdu\logs`.
  - `sopdu-cli` test binary (`cargo run --bin sopdu-cli -- ...`).
- [x] **Phase 2 — YARA-X Rules, PE Analysis & Risk Scoring**
  - `yara-x` compiler loading `rules/*.yar` ([rules/sopdu_base.yar](rules/sopdu_base.yar)) with thread-safe scanning.
  - Panic-free `goblin` PE parser: Shannon entropy per section, suspicious import detection, packer heuristics, and embedded Authenticode certificate table check.
  - Deterministic `0..=100` risk scorer with per-file explanatory reasons integrated into `Scanner` and `sopdu-cli inspect`.
- [x] **Phase 3 — IPC Protocol, Windows Service & Slint Desktop UI**
  - `sopdu-ipc`: `serde` request/response/event protocol (`ClientRequest`, `ServiceMessage`) with 4-byte LE length-prefixed JSON framing over `\\.\pipe\SopduService`.
  - `sopdu-service`: `windows-service` (`SopduService` as `SYSTEM`) + `--console` dev mode, Tokio named-pipe server with `Authenticated Users` DACL, real-time `notify` watcher, and persistent scan/detection history.
  - `sopdu-ui`: Apple-style light/dark Slint desktop app with Dashboard (status shield), Scan screen (animated `ProgressRing`, live path, threats counter, pause/resume/cancel), Protection toggle, Quarantine (restore/delete), History, Settings, system tray (`tray-icon`), and Windows toast notifications (`winrt-notification`).
- [x] **Phase 4 — Low-CPU Real-Time Protection, USB Auto-Scan, Scheduled Scans & Exclusions**
  - Bounded `DebounceQueue` (400 ms settle, 5 s cooldown, 512-item cap) and `THREAD_PRIORITY_BELOW_NORMAL` worker thread watching `Downloads`, `Desktop`, `Documents`, and `Temp`.
  - USB/removable drive monitor (`GetDriveTypeW` / `DRIVE_REMOVABLE`) auto-scanning newly inserted drives.
  - Scheduled scan runner (`Daily` / `Weekly`) persisted in `ProgramData\Sopdu\config.toml`.
  - Protection toggles and Exclusions editor wired into `sopdu-ui` over `sopdu-ipc`.
- [x] **Phase 5 — Ransomware Shield, Persistence Scanner, Download Protection, Cloud Lookup, Signed Updates & Report Export**
  - **Ransomware Shield:** Protected folders (`Documents`, `Desktop`, `Pictures`), ransomware extension checks, and sliding-window `MassModDetector` integrated into `sopdu-service` and `sopdu-ui`.
  - **Startup & Persistence Scanner:** Inspects Registry `Run`/`RunOnce` keys, Startup folder, Scheduled Tasks, and Windows Services, with risk scoring and UI **Tools** tab.
  - **Download Protection:** Partial-download filtering (`.crdownload`, `.part`, `.tmp`) and Windows Mark-of-the-Web (`Zone.Identifier` ADS) inspection.
  - **Cloud Hash Lookup & Signed Updates:** `CloudLookupClient` with 3s timeout & cache; Ed25519-signed signature update verification (`verify_and_apply_update`).
  - **Report Export:** JSON and HTML security posture/scan report export wired into `sopdu-service` and `sopdu-ui` **Tools** tab.
- [x] **Phase 6 — Self-Protection, Installer, Code-Signing Notes, Benchmarks & Allowlist**
  - **False-Positive Safeguards:** `TrustedAllowlist` (SHA-256) and `is_allowlisted_signed_windows_binary` suppressing heuristic false positives for signed Windows system binaries (while never overriding confirmed malicious hashes).
  - **Self-Protection:** `IntegrityManifest` / `verify_integrity` tamper detection, `SERVICE_PROTECTION_SDDL` SCM ACLs, and `apply_data_dir_acl` (`ProgramData\Sopdu`).
  - **Installer & Code Signing:** Inno Setup script ([installer/sopdu.iss](installer/sopdu.iss)) and Authenticode/Ed25519 guide ([docs/CODE_SIGNING.md](docs/CODE_SIGNING.md)).
  - **Performance Benchmarks:** Stable-Rust benchmark binary `sopdu-bench` measuring SHA-256, YARA-X, PE analysis, and full scan throughput.
- [ ] **Phase 7 — Kernel Minifilter Driver (C/C++, Future Phase)**
  - Kernel-mode `IRP_MJ_CREATE` / `IRP_MJ_CLEANUP` minifilter driver communicating with `sopdu-service` (not started yet).

---

## Building & Testing

```powershell
cargo build
cargo test
```

### Running Service & UI Locally (Console Mode)

1. Start the service in interactive console mode (no admin needed for local testing):
   ```powershell
   cargo run -p sopdu-service -- --console
   ```
2. In a second terminal, launch the Slint desktop UI:
   ```powershell
   cargo run -p sopdu-ui
   ```

### Installing as a Windows Service (`SYSTEM`, Administrator PowerShell)

```powershell
cargo build --release -p sopdu-service
sc.exe create SopduService binPath= "C:\path\to\sopdu-service.exe" start= auto
sc.exe start SopduService
```

### Running Performance Benchmarks

```powershell
cargo run --release -p sopdu-engine --bin sopdu-bench
```

### Building the Installer (Inno Setup)

1. Build release binaries: `cargo build --release --workspace`
2. Sign binaries per [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md)
3. Compile [installer/sopdu.iss](installer/sopdu.iss) with Inno Setup Compiler (`ISCC.exe`).

### Testing via `sopdu-cli`

```powershell
cargo run --bin sopdu-cli -- scan custom C:\path\to\folder
cargo run --bin sopdu-cli -- scan quick --quarantine
cargo run --bin sopdu-cli -- inspect C:\path\to\file.exe
cargo run --bin sopdu-cli -- import-mb path\to\full_sha256.txt
cargo run --bin sopdu-cli -- quarantine list
cargo run --bin sopdu-cli -- quarantine restore <id>
cargo run --bin sopdu-cli -- quarantine delete <id>
```

---

## License & Copyright

Copyright (c) 2026 **JOJIN JOHN**. All Rights Reserved.  
See [LICENSE](LICENSE) for full terms.

- **Allowed:** Download and run the compiled `.exe` binaries; fork on GitHub to report issues or submit pull requests back to upstream.
- **Prohibited:** Stealing, copying, rebranding, redistributing, or creating derivative/competing works from this codebase without written permission from **JOJIN JOHN**. Violations are subject to **DMCA takedown, GitHub ban, and legal action**.
