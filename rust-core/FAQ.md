# Frequently Asked Questions (FAQ) — `NALA-oclp-rs v3.0.0-rc.6-nala.2`

### 1. Is `NALA-oclp-rs` really 100% Pure Safe Rust with zero Python?
Yes — the entire control-plane, CLI, hardware prober, upstream manifest compiler, OpenCore `1.0.6` `config.plist` builder, Differential Parity Oracle, Dual-Slot EFI-A/B rollback guardian, 14-tool MCP server, and offline AAA Cockpit compile to a single **`589 KB`** Rust binary (`#![forbid(unsafe_code)]`, `0` external crates, `0%` Python).

### 2. Why are `OpenCorePkg`, `Lilu`, `WhateverGreen`, `CryptexFixup`, and `PatcherSupportPkg` NOT rewritten in Rust?
Apple's UEFI firmware and XNU kernel (`Darwin 20..25`) require authentic PE32+ `.efi` drivers, C++/IOKit Mach-O `.kext` binaries, and Apple Metal 31001/3802 / Non-Metal frameworks from Dortania, Acidanthera, and Apple's KDK. `NALA-oclp-rs` orchestrates, validates, and pins these official upstream binaries with FIPS 180-4 SHA-256 without bundling 1.02 GB of Python/wxPython runtime.

### 3. What changed in Dortania `3.0.0-rc.6` that I must watch out for?
- **`PatcherSupportPkg 2.0.14`** introduces **Slimmed 3802 Metal** with full 3802/31001 coexistence and **Split Legacy GCN**.
- If a Mac was previously patched with an older `3.0.0-rc.1..rc.5` 3802 Metal build, upstream `afe8325c` requires **reverting/unpatching root patches first** before re-patching (`nala-oclp-rs plan-patch` flags this automatically).
- **Rootless Wireless & Coexistence Daemon (`567d4361`)** adds `LegacyWiFiCompat 1.0.0` + `IOSkywalkFamily 1.2.1` + `IO80211FamilyLegacy 1.0.1` + `AirPortBrcmNIC-Tahoe 1.0.1`.
- **T1 Macs (`MacBookPro13,x` / `14,x`)** receive `AppleKeyStore 1.3.0` fixing Apple Online Services / iCloud on macOS 26 Tahoe.

### 4. How does Dual-Slot EFI-A/B Rollback protect my Mac or Proxmox VM?
Before writing a new `EFI/OC/config.plist`, `nala-oclp-rs dual-slot-efi` stages and SHA-256-verifies the new file in a temporary directory, moves the working `EFI/OC` into `EFI/OC_NCSP_LAST_GOOD` (Slot B), and swaps atomically. Running `nala-oclp-rs dual-slot-efi --rollback --efi-root <dir>` restores Slot B to Slot A immediately.
