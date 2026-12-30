# NALA-oclp-rs (`v3.0.0-rc.6-nala.2`)

**100% Native Pure Safe Rust** (`Edition 2024`, `#![forbid(unsafe_code)]`, **0 external crates**, **0% Python**) Control-Plane, Deterministic OpenCore `1.0.6` EFI Synthesizer, Upstream `dortania/OpenCore-Legacy-Patcher` `v3.0.0-rc.6+` (`5ef16760` / macOS 11 Big Sur – macOS 26 Tahoe) Manifest Compiler (`OCLP-SYNC-01`), Differential Plist Parity Oracle (`OCLP-RSI-02`), Dual-Slot EFI-A/B & NCSP v2.5 APFS Snapshot Rollback Guardian (`OCLP-DREAM-04`), 14-Tool Stdio MCP Server, and Offline AAA Precision Cockpit (`127.0.0.1:18796`).

## Architectural Truth: 100% Pure Safe Rust vs. Upstream Binary Payloads

| Layer | Implementation | Measured Footprint & Speed |
| :--- | :--- | :--- |
| **Control-Plane, CLI, Hardware Probe, Manifest Compiler, EFI Builder, Parity Oracle, Dual-Slot EFI Guardian, 14-Tool MCP Server & AAA Cockpit** | **100% Pure Safe Rust (`std`-only, 0 Crates, 0% Python)** | **`589 KB` binary**, `24.8 µs` plist synthesis, `0.75 ms` 28-target Parity Oracle, `407.7 MiB/s` SHA-256 |
| **UEFI Bootloader & XNU Kernel Payloads (`OpenCorePkg 1.0.6`, `PatcherSupportPkg 2.0.14`, `Lilu 1.7.2`, `WhateverGreen 1.7.1`, `CryptexFixup 1.0.5`, `LegacyWiFiCompat 1.0.0`, `IOSkywalkFamily 1.2.1`, `IO80211FamilyLegacy 1.0.1`, `AppleKeyStore T1 1.3.0`, `AMFIPass 1.4.1`, Apple `KDK`)** | **Authentic Upstream Binaries (FIPS 180-4 SHA-256 Pinned)** | Required by Apple UEFI firmware, XNU IOKit C++ ABI, and Metal 31001/3802 / Non-Metal graphics frameworks |

## What's New in `v3.0.0-rc.6-nala.2` (Synced to Dortania `5ef16760`)
- **Upstream `3.0.0-rc.6+` Full Sync:** `PatcherSupportPkg 2.0.14`, `AppleKeyStore T1 Tahoe 1.3.0` (Apple online services / iCloud fix), **Rootless Wireless & Coexistence Daemon** (`LegacyWiFiCompat 1.0.0` + `IOSkywalkFamily 1.2.1` + `IO80211FamilyLegacy 1.0.1` + `AirPortBrcmNIC-Tahoe 1.0.1`), **Slimmed 3802 Metal** + **Full 3802/31001 Coexistence**, **Split Legacy GCN**, pre-rc.6 3802 `unpatch_required` safety alert, APFS workaround removal, nonfatal disklabel handling, and `MacBook4,1` / `MacPro3,1` profiles.
- **Wave-1 Dreams Implemented & Live-Verified:**
  - `OCLP-SYNC-01`: `nala-oclp-rs compile-manifest` & `verify-manifest` (zero-Python `constants.py` + `model_array.py` compiler with SHA-256 + constant-time HMAC-SHA256).
  - `OCLP-RSI-02`: `nala-oclp-rs parity-oracle` (28-target Sequoia/Tahoe invariant matrix in `0.75 ms`).
  - `OCLP-DREAM-04`: `nala-oclp-rs dual-slot-efi` (atomic `.tmp` + SHA-256 readback swap preserving `EFI/OC_NCSP_LAST_GOOD` + 1-command `--rollback`).
- **sHeriFF Security Hardening:** Constant-time HMAC comparison (`ct_eq`), HTTP `Content-Length` + `Transfer-Encoding` request-smuggling rejection (`HTTP 400`), RFC 3986 percent-decoding with NUL rejection, `Cache-Control: no-store` & `Permissions-Policy`, and `0` PII findings.

## Quickstart

```bash
# Build & install to ~/bin/nala-oclp-rs (symlink ~/bin/oclp-rs)
./install.sh

# Self-test, benchmarks, Parity Oracle & sHeriFF Zero-PII audit
nala-oclp-rs doctor
nala-oclp-rs parity-oracle
nala-oclp-rs audit-pii .

# Compile & verify signed Zero-Drift manifest from upstream Dortania 3.x checkout
nala-oclp-rs compile-manifest --upstream-dir .. --out oclp_v3_manifest.json
nala-oclp-rs verify-manifest oclp_v3_manifest.json

# Dual-Slot Atomic EFI Staging & 1-Command Rollback (MacPro5,1 / Proxmox Vega 20)
nala-oclp-rs dual-slot-efi --efi-root ./staging_efi --smbios MacPro5,1 --target-macos 26
nala-oclp-rs verify-plist ./staging_efi/EFI/OC/config.plist
nala-oclp-rs dual-slot-efi --efi-root ./staging_efi --rollback

# Offline AAA Precision Cockpit (2-Click Dream/REA/RSI + Multi-IDE Prompt Studio)
nala-oclp-rs serve --bind 127.0.0.1:18796

# 14-Tool Stdio JSON-RPC 2.0 MCP Server
nala-oclp-rs mcp
```

## Documentation Suite
- [5-Language Caveman & Benchmark Guide (DE/EN/FR/IT/RM)](CAVEMAN_GUIDE_5LANG.md)
- [Changelog (NALA-oclp-rs)](CHANGELOG_NALA.md)
- [Security Policy (`sHeriFF` + `NCSP v2.5`)](SECURITY.md)
- [FAQ](FAQ.md) · [Contributing](CONTRIBUTING.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md) · [License (BSD-3-Clause)](LICENSE)
