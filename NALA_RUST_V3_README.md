# NALA-OpenCore-Legacy-Patcher (`v3.0.0-rc.6-nala.2`) — Upstream Dortania `3.0.0-rc.6+` + 100% Pure Safe Rust `rust-core/`

This repository combines:
1. **Fresh Upstream Dortania OpenCore Legacy Patcher `v3.0.0-rc.6+` (`main` @ `5ef16760` — macOS 26 Tahoe)** synced cleanly via fast-forward (`upstream-3x-clean` preserves pure upstream `dortania/OpenCore-Legacy-Patcher` for zero-conflict future updates; `backup-v2.5.0-pre-v3` and `backup-v3.0.0-rc.5-pre-rc6` tags preserve full rollback history).
   - Includes `PatcherSupportPkg 2.0.14`, `AppleKeyStore T1 Tahoe 1.3.0` (Apple online services fix), **Rootless Wireless + Coexistence Daemon** (`LegacyWiFiCompat 1.0.0`, `IOSkywalkFamily 1.2.1`, `IO80211FamilyLegacy 1.0.1`, `AirPortBrcmNIC-Tahoe 1.0.1`), **Slimmed 3802 Metal** + **Full 3802/31001 Coexistence**, **Split Legacy GCN**, `AMFIPass 1.4.1`, `MacBook4,1`, `MacPro3,1`, APFS workaround removal & nonfatal disklabel.
2. **`rust-core/` — `NALA-oclp-rs` (`v3.0.0-rc.6-nala.2`)**: 100% Native Pure Safe Rust (`Edition 2024`, `#![forbid(unsafe_code)]`, **0 external crates**, **0% Python**, `589 KB` binary):
   - **`OCLP-SYNC-01` Zero-Drift Manifest Compiler:** Compiles upstream `constants.py` + `model_array.py` directly into SHA-256 + constant-time HMAC-SHA256 signed [`rust-core/oclp_v3_manifest.json`](rust-core/oclp_v3_manifest.json) without Python.
   - **`OCLP-RSI-02` Differential Plist Parity Oracle:** Validates 28 SMBIOS × Sequoia/Tahoe invariants in `0.75 ms`.
   - **`OCLP-DREAM-04` Dual-Slot EFI-A/B Rollback Guardian:** Atomic `.tmp` + SHA-256 swap preserving `EFI/OC_NCSP_LAST_GOOD` + 1-command `--rollback`.
   - **14-Tool Stdio MCP Server** & **Offline AAA Precision Cockpit (`127.0.0.1:18796`)** with `SEC-01..05` + HTTP CL/TE request-smuggling block + 2-Click Dream/REA/RSI & Multi-IDE Prompt Studio.

## Build & Verify `rust-core/` (Zero Python)
```bash
cd rust-core
./install.sh
nala-oclp-rs doctor
nala-oclp-rs parity-oracle
nala-oclp-rs verify-manifest oclp_v3_manifest.json
nala-oclp-rs serve --bind 127.0.0.1:18796
```

## Full Documentation
- [`rust-core/README.md`](rust-core/README.md) · [`CAVEMAN_GUIDE_5LANG.md`](CAVEMAN_GUIDE_5LANG.md)
- [`rust-core/CHANGELOG_NALA.md`](rust-core/CHANGELOG_NALA.md) · [`rust-core/SECURITY.md`](rust-core/SECURITY.md)
- [`rust-core/FAQ.md`](rust-core/FAQ.md) · [`rust-core/CONTRIBUTING.md`](rust-core/CONTRIBUTING.md) · [`rust-core/THIRD_PARTY_NOTICES.md`](rust-core/THIRD_PARTY_NOTICES.md)
