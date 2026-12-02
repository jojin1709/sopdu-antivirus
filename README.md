<p align="center">
  <img src="docs/assets/logo.png" width="160" alt="Sopdu Logo" />
</p>

<h1 align="center">Sopdu</h1>

<p align="center"><em>Guardian of your frontier.</em></p>

<p align="center"><em>A native Windows 10/11 (x64) defensive antivirus with a calm Apple-style Slint desktop UI and a privileged <code>SYSTEM</code> Windows Service, built in pure Rust.</em></p>

<p align="center">
  <a href="https://jojin1709.github.io/sopdu-antivirus/"><img src="https://img.shields.io/badge/Website-jojin1709.github.io%2Fsopdu--antivirus-214fc4?style=flat-square" alt="Website"></a>
  <a href="https://github.com/jojin1709/sopdu-antivirus/releases/latest"><img src="https://img.shields.io/github/v/release/jojin1709/sopdu-antivirus?style=flat-square&color=0A84FF" alt="Latest Release"></a>
  <a href="https://github.com/jojin1709/sopdu-antivirus/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/jojin1709/sopdu-antivirus/release.yml?branch=main&style=flat-square&label=build" alt="Build"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Source--Available-30363d?style=flat-square" alt="License"></a>
  <a href="https://www.rust-lang.org"><img src="https://img.shields.io/badge/Built%20with-Rust-000000?style=flat-square&logo=rust" alt="Built with Rust"></a>
  <a href="https://slint.dev"><img src="https://img.shields.io/badge/Made%20with-Slint-2379F4?style=flat-square" alt="Made with Slint"></a>
  <br>
  <a href="https://github.com/jojin1709/sopdu-antivirus"><img src="https://img.shields.io/github/stars/jojin1709/sopdu-antivirus?style=social" alt="GitHub stars"></a>
  <a href="https://github.com/sponsors/jojin1709"><img src="https://img.shields.io/github/sponsors/jojin1709?style=social&label=Sponsor" alt="GitHub Sponsors"></a>
</p>

<p align="center">Pure Rust + Slint · Zero Electron overhead · YARA-X + PE Heuristics · AES-256-GCM Quarantine · Named-Pipe Privilege Separation</p>

<p align="center">
  <a href="https://jojin1709.github.io/sopdu-antivirus/">Website</a> ·
  <a href="#why-sopdu">Features</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#building--running">Build &amp; Run</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="https://github.com/jojin1709/sopdu-antivirus/issues">Issues</a>
</p>

<p align="center">Made in India 🇮🇳 by <a href="https://github.com/jojin1709">JOJIN JOHN</a> · <a href="https://github.com/sponsors/jojin1709">❤️ Sponsor me</a> · <a href="https://www.linkedin.com/in/jojin-john/">LinkedIn</a></p>

---

## Why Sopdu

- **Zero Electron Overhead** — Native Rust Windows Service (`SYSTEM`) and unprivileged Slint desktop app communicating strictly over a Windows named pipe (`\\.\pipe\SopduService`). Closing the UI never interrupts protection.
- **Panic-Free Multi-Threaded Engine** — Bounded reads (`max_file_size_bytes`), `rayon` thread-pool scanning, graceful handling of locked/corrupt/huge files, and `Result`-based error propagation with zero `unwrap()` on file parsing.
- **YARA-X & PE Heuristics (`0–100` Risk Score)** — Compiles `rules/*.yar` via `yara-x`, parses PE sections with `goblin` for Shannon entropy, suspicious API imports, packer detection, and Authenticode certificate status, plus an allowlist for signed Windows system binaries.
- **Encrypted Quarantine Vault** — Isolates threats in `ProgramData\Sopdu\quarantine` with AES-256-GCM encryption, stripped execute permissions (`icacls`), JSON metadata sidecars, SHA-256-verified restore, and permanent deletion.
- **Low-CPU Real-Time & Ransomware Shield** — Debounced `notify` watcher (`400 ms` settle, `5 s` cooldown, `512`-item cap, `THREAD_PRIORITY_BELOW_NORMAL`), Mark-of-the-Web (`Zone.Identifier`) download protection, USB auto-scan on insert, scheduled scans, and sliding-window mass-modification detection in protected folders.
- **Persistence Scanner, Signed Updates & Reports** — Audits Registry `Run`/`RunOnce` keys, Startup folder, Scheduled Tasks, and Windows Services; verifies Ed25519-signed signature updates; exports JSON & HTML security reports.

---

## Architecture

```mermaid
flowchart LR
    UI["sopdu-ui (Slint · Standard User)"] <-->|"Named Pipe (sopdu-ipc)"| SVC["sopdu-service (SYSTEM Service)"]
    SVC --> ENG["sopdu-engine (Scanner · YARA-X · PE · Quarantine)"]
    SVC --> RT["Real-Time Watcher · USB · Scheduler"]
    ENG --> RULES["rules/*.yar + signatures.db"]
    ENG --> VAULT["ProgramData\\Sopdu\\quarantine (AES-256-GCM)"]
```

| Crate / Path | Role | Privilege |
| :--- | :--- | :--- |
| [`crates/sopdu-ipc`](crates/sopdu-ipc) | Shared `serde` message types & 4-byte LE framed JSON protocol | Shared library |
| [`crates/sopdu-engine`](crates/sopdu-engine) | Scan engine, `yara-x`, `goblin` PE analysis, risk scoring, AES-GCM quarantine, updater, reports | Library |
| [`crates/sopdu-service`](crates/sopdu-service) | `windows-service` (`SopduService`), named-pipe server, low-CPU real-time watcher, USB & scheduler | `SYSTEM` (Service) |
| [`crates/sopdu-ui`](crates/sopdu-ui) | Calm blue/white Apple-style Slint desktop app (light/dark mode), system tray, toast notifications | Standard User (no admin) |
| [`rules/`](rules) | Defensive `.yar` rules compiled by `yara-x` | Data |
| [`installer/sopdu.iss`](installer/sopdu.iss) | Inno Setup x64 installer with hardened service & `ProgramData\Sopdu` ACLs | Installer |

---

## Building & Running

> **System Requirements:** Windows 10 or 11 (64-bit) and Rust (`stable-x86_64-pc-windows-gnu` pinned in `rust-toolchain.toml`, or MSVC with Visual Studio C++ Build Tools).

### Build & Test

```powershell
cargo build
cargo test
```

### Run Service & UI Locally (Console Mode, No Admin Needed)

1. Terminal 1 — start the service in interactive console mode:
   ```powershell
   cargo run -p sopdu-service -- --console
   ```
2. Terminal 2 — launch the Slint desktop UI:
   ```powershell
   cargo run -p sopdu-ui
   ```

### Install as a Windows Service (`SYSTEM`, Administrator PowerShell)

```powershell
cargo build --release --workspace
sc.exe create SopduService binPath= "C:\path\to\sopdu-service.exe" start= auto
sc.exe start SopduService
```

See [docs/CODE_SIGNING.md](docs/CODE_SIGNING.md) and [installer/sopdu.iss](installer/sopdu.iss) for Authenticode signing and Inno Setup packaging.

### CLI & Benchmarks

```powershell
# Scan a folder or inspect a single executable
cargo run --bin sopdu-cli -- scan custom C:\path\to\folder
cargo run --bin sopdu-cli -- inspect C:\path\to\file.exe
cargo run --bin sopdu-cli -- import-mb path\to\full_sha256.txt

# Quarantine management
cargo run --bin sopdu-cli -- quarantine list
cargo run --bin sopdu-cli -- quarantine restore <id>
cargo run --bin sopdu-cli -- quarantine delete <id>

# Release performance benchmark
cargo run --release -p sopdu-engine --bin sopdu-bench
```

---

## Roadmap

- [x] **Phase 0** — Workspace scaffolding, crate boundaries, `README.md`, and `PLAN.md`
- [x] **Phase 1** — Bounded file walker, SHA-256 hasher, sorted signature DB, MalwareBazaar importer, AES-256-GCM quarantine, `sopdu-cli`
- [x] **Phase 2** — `yara-x` integration (`rules/*.yar`), `goblin` PE entropy/imports/packer/signature analysis, `0–100` risk scorer
- [x] **Phase 3** — `sopdu-ipc` named-pipe protocol, `sopdu-service` (`windows-service`), Slint UI (Dashboard, animated Scan ring, Quarantine), tray icon & toast notifications
- [x] **Phase 4** — Low-CPU debounced real-time watcher, USB auto-scan on insert, scheduled scans, UI exclusions editor
- [x] **Phase 5** — Ransomware Shield, Startup/Persistence scanner, Download MOTW protection, Cloud hash lookup, Ed25519-signed updates, JSON/HTML report export
- [x] **Phase 6** — False-positive allowlist for signed Windows binaries, self-protection integrity & ACLs, Inno Setup installer, code-signing guide, benchmarks
- [ ] **Phase 7** — Windows Kernel Minifilter Driver (C/C++, future phase)

---

## Sponsors

<p align="center">
  <strong>Sopdu</strong> is free for personal use. If it helped protect your system or you appreciate the engineering, please consider sponsoring development.<br>
  Your support helps cover EV code-signing certificates, WHQL driver attestation, and ongoing threat-engine research.
</p>

<p align="center">
  <a href="https://github.com/sponsors/jojin1709"><img src="https://img.shields.io/badge/Sponsor_on_GitHub-%E2%9D%A4-db61a2?style=for-the-badge&logo=githubsponsors&logoColor=white" alt="Sponsor on GitHub"></a>
  <a href="https://buymeacoffee.com/jojin1709"><img src="https://img.shields.io/badge/Buy_me_a_coffee-%E2%98%95-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black" alt="Buy me a coffee"></a>
</p>

---

## License & Copyright

Sopdu is **source-available** under the **[Sopdu Proprietary Source-Available License](LICENSE)** (*You may download and run the `.exe`, and fork to contribute or report issues. You may not steal, copy, or redistribute this work.*).  
Unauthorized copying, plagiarism, or redistribution will result in **DMCA takedown notices, GitHub ban, and legal action**.  
Sopdu uses **Slint** under the Slint Royalty-free Desktop, Mobile, and Web Applications License — Made with [Slint](https://slint.dev).

<p align="center">
  <sub>Developed by <strong>JOJIN JOHN</strong> · <a href="https://www.linkedin.com/in/jojin-john/">LinkedIn</a> · <a href="mailto:jojinn1709@gmail.com">jojinn1709@gmail.com</a> · <a href="LICENSE">LICENSE</a> · <a href="SECURITY.md">SECURITY.md</a> · <a href="CONTRIBUTING.md">CONTRIBUTING.md</a> · <a href="CHANGELOG.md">CHANGELOG.md</a> · <a href="docs/CODE_SIGNING.md">CODE_SIGNING.md</a></sub>
</p>
