# Sopdu Implementation Plan

Detailed phase-by-phase engineering plan for **Sopdu** ("Guardian of your frontier.").

---

## Phase 0 — Workspace Scaffolding & Roadmap (Current)
**Goal:** Establish the Cargo workspace, crate boundaries, `rules/` directory, `README.md`, and `PLAN.md`.
- `Cargo.toml` workspace root with 4 member crates: `sopdu-ipc`, `sopdu-engine`, `sopdu-service`, `sopdu-ui`.
- `rules/` directory for YARA-X rules.
- Verify `cargo build` and `cargo test` succeed cleanly.

---

## Phase 1 — IPC Protocol, Config & Structured Logging
**Goal:** Define the contract between UI and Service, configuration persistence, and `tracing` file logging.
- **`sopdu-ipc`:**
  - `serde`-serializable request/response/event enums (`ClientRequest`, `ServiceResponse`, `ServiceEvent`, `ScanType`, `ScanState`, `ProtectionStatus`, `QuarantineEntry`, `HistoryEntry`, `ThreatFinding`).
  - Length-prefixed JSON framing helpers over `Read` / `Write` streams.
- **Config & Exclusions (`sopdu-engine`):**
  - Load/save `ProgramData\Sopdu\config.toml` (with testable custom root override).
  - Exclusions (paths, folder prefixes, file extensions), max scan file size limit, thread pool size, theme preference.
  - Default config generation if missing; graceful fallback/error on corrupt TOML.
- **Logging:**
  - `tracing` + `tracing-appender` daily rolling logs to `ProgramData\Sopdu\logs`.
- **Tests:** IPC round-trip serialization, framing edge cases, config load/save/default, exclusion matching.

---

## Phase 2 — Scan Engine & YARA-X Integration
**Goal:** Build a panic-free, bounded, multi-threaded scan engine in `sopdu-engine`.
- **YARA-X Rule Compiler (`rules/`):**
  - Load and compile `.yar` files from `rules/`; report invalid rules via `Result` without panicking.
  - Add starter defensive `.yar` rules (e.g., EICAR test signature).
- **Safe File Scanner:**
  - Zero `unwrap()` on file I/O or parsing; typed `EngineError` via `thiserror`.
  - Cap read sizes (`max_file_size_bytes` from config) so huge files do not exhaust memory.
  - Gracefully handle locked, permission-denied, vanishing, or corrupt files (record skipped/error count, never crash).
  - Compute SHA-256 of scanned/flagged files.
  - Thread-pool scanning (`rayon` or bounded worker pool) with `AtomicBool` pause/resume/cancel controls and live progress callbacks.
- **Tests:** EICAR detection, clean file pass, oversized file cap, locked/missing file handling, invalid YARA rule error handling, exclusion filtering, cancel/pause behavior.

---

## Phase 3 — Encrypted Quarantine Vault
**Goal:** Safely isolate, encrypt, restore, and permanently delete detected threats in `sopdu-engine`.
- **Storage Layout:** `ProgramData\Sopdu\quarantine\` containing `<uuid>.qdata` (encrypted payload) and `<uuid>.json` (metadata: original path, SHA-256, timestamp, threat name, size).
- **Encryption & Permissions:**
  - AES-256-GCM encryption (`aes-gcm`) with per-file random 96-bit nonce.
  - Key protection (Windows DPAPI or protected key file with restricted ACLs).
  - Strip execute rights / apply restrictive Windows ACLs on quarantined files.
- **Operations:**
  - `quarantine_file(path, threat_name)` -> move/copy+remove, encrypt, write metadata.
  - `list_quarantine()` -> read metadata entries (resilient to corrupt individual entries).
  - `restore_file(id)` -> decrypt, verify SHA-256 integrity, restore to original path.
  - `delete_permanent(id)` -> remove encrypted payload and metadata.
- **Tests:** Full quarantine -> verify encrypted bytes differ from plaintext -> restore -> verify SHA-256 & content match; permanent delete; corrupt metadata handling.

---

## Phase 4 — Windows Service & Real-Time Protection
**Goal:** Implement `sopdu-service` running as `SYSTEM` (plus `--console` dev mode), owning the engine, named-pipe server, and real-time file watcher.
- **Windows Service Lifecycle (`windows-service`):**
  - Register/run as Windows Service (`SopduService`), handle `Stop` / `Shutdown` control codes cleanly.
  - `--console` CLI flag for local development and testing without service installation.
- **Named-Pipe IPC Server:**
  - Listen on `\\.\pipe\SopduService` with a security descriptor allowing standard authenticated users (the unprivileged UI) to connect.
  - Concurrent client handling; UI disconnect does not interrupt active scans or real-time protection.
- **Real-Time Protection:**
  - Directory watcher (`notify` / `ReadDirectoryChangesW`) with debouncing and exclusion filtering.
  - Automatically scan newly created/modified files and quarantine or log threats based on policy.
- **History Persistence:**
  - Append scan summaries and threat detections to `ProgramData\Sopdu\history.jsonl` (or SQLite/JSON store).
- **Tests:** Named-pipe IPC client-server round-trip, service command handling, real-time watcher detecting an EICAR file in a temp directory.

---

## Phase 5 — Slint Desktop Application (`sopdu-ui`)
**Goal:** Build the unprivileged, Apple-style Slint desktop UI communicating exclusively via `sopdu-ipc` over the named pipe.
- **Design System:**
  - Calm blue/white palette, light & dark mode, clean typography, smooth animations, reusable custom Slint components (`ShieldStatus`, `ProgressRing`, `ToggleSwitch`, `SidebarNav`, `StatusCard`).
- **Screens:**
  1. **Dashboard:** Big status shield (`Protected` / `At risk` / `Scanning`), 1-click Quick Scan, system summary.
  2. **Scan:** Animated progress ring, live file path, threats counter, pause/resume/cancel, max 2 clicks to start any scan.
  3. **Protection:** Real-time protection and engine toggles.
  4. **Quarantine:** List items with threat name, original path, date; Restore and Permanent Delete actions.
  5. **History / Logs:** Scan history and threat/event log viewer.
  6. **Tools:** Custom file/folder scan, YARA rules status/reload.
  7. **Settings:** Light/Dark theme, exclusions editor, max scan file size, logging preferences.
- **IPC Client:** Background worker thread with auto-reconnect, pushing updates to Slint event loop.
- **Tests:** View-model / state mapping and IPC event handling unit tests.

---

## Phase 6 — Hardening & Kernel Minifilter Preparation (Future)
**Goal:** End-to-end verification, deployment tooling, and architecture prep for the future C/C++ Windows Kernel Minifilter driver.
- Service install/uninstall documentation (`sc.exe`) and ACL verification.
- Large-tree scan benchmarks and memory-cap verification.
- Design specification for the later C/C++ kernel minifilter driver (`IRP_MJ_CREATE` / `IRP_MJ_CLEANUP` -> user-mode service port). *(Kernel driver code is explicitly deferred to a later phase.)*
