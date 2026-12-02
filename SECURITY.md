# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Sopdu** (such as a scanner panic, quarantine bypass, named-pipe privilege escalation, or update verification issue), please report it responsibly:

- **Email:** [jojinn1709@gmail.com](mailto:jojinn1709@gmail.com)
- **GitHub Security Advisories:** Open a private advisory at https://github.com/jojin1709/sopdu-antivirus/security/advisories

Please do **not** publish exploit details or unpatched vulnerabilities in public issues before a fix is released.

## Scope & Architecture Security Boundaries

- `sopdu-service` runs as `SYSTEM` and owns `sopdu-engine`, `ProgramData\Sopdu`, and the quarantine vault.
- `sopdu-ui` runs unprivileged and communicates strictly via `\\.\pipe\SopduService` using `sopdu-ipc`.
- Signed signature updates require strict Ed25519 verification before modifying `signatures.db`.
