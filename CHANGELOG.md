# Changelog

All notable changes to **Sopdu** will be documented in this file.

## [0.1.2] - 2026-12-03
### Fixed & Improved
- **Fixed 0-byte file false positive:** Removed `Sopdu.Test.EmptyMarker.Disabled` from `sample_signatures.db`, filtered `.Disabled` entries in `SignatureDb::parse_tsv`, and skipped 0-byte empty files in `Scanner::assess_file`.
- **Fixed `ProgressRing` 100% arc overflow:** Split 100% ring into two 180° arcs with `clip: true` so the ring never overflows over the "Threat Scan" header.
- **Fixed Scan screen button layout:** Fixed stretched `Quick Scan` / `Full Scan` buttons with clean pill widths.
- **AMOLED Dark Mode:** Switched Dark Mode from slate-blue to true AMOLED black (`#000000` canvas, `#0C0C0E` cards, `#222228` borders).
- **ListView spacing:** Added clean 10 px vertical gaps between Quarantine, History, and Persistence cards.

## [0.1.1] - 2026-12-02
### Fixed & Improved
- Hidden console terminal window on `sopdu-ui.exe` (`#![windows_subsystem = "windows"]`).
- Redesigned Slint UI & UX with light ice-blue sidebar, vector navigation icons, glowing hero shield, pill scan buttons, 4-card protection toggles, and bottom summary strip.
- Fixed Dashboard status so `Service Offline` accurately displays amber warning instead of `You're protected`.
- Embedded official blue feather `sopdu.ico` into `sopdu-ui.exe`, `sopdu-service.exe`, window titlebar, and `SopduSetup-0.1.1-x64.exe`.
- Fixed `SopduService` registration in `installer/sopdu.iss` and `ProgramData\Sopdu\rules` path resolution.
- Added `SECURITY.md`, `CONTRIBUTING.md`, and `CHANGELOG.md`.

## [0.1.0] - 2026-12-02
### Added
- Initial release covering Phases 0–6: `sopdu-engine`, `sopdu-ipc`, `sopdu-service`, `sopdu-ui`, YARA-X integration, PE heuristics, AES-256-GCM quarantine, Ransomware Shield, Persistence Scanner, Download MOTW protection, Cloud Lookup, Ed25519-signed updates, Report Export, and Inno Setup installer.
