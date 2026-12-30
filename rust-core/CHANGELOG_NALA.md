# Changelog — `NALA-oclp-rs`

## `v3.0.0-rc.6-nala.2` (2026-12-30)
### Upstream Sync (`dortania/OpenCore-Legacy-Patcher` `d7a3d94f..5ef16760`, +26 Commits)
- Synced `upstream-3x-clean` and `main` cleanly to Dortania **`3.0.0-rc.6+` (`5ef16760`)**.
- Updated binary payload catalog:
  - `PatcherSupportPkg`: `2.0.5` -> **`2.0.14`**
  - `AppleKeyStore (T1 Tahoe)`: `1.2.0` -> **`1.3.0`** (online services / iCloud fix)
  - `IOSkywalkFamily`: `1.2.0` -> **`1.2.1`**, `IO80211FamilyLegacy`: `1.0.0` -> **`1.0.1`**, `AirPortBrcmNIC-Tahoe`: `1.0.0` -> **`1.0.1`**
  - Added **`LegacyWiFiCompat 1.0.0`** (Rootless Wireless & Coexistence Daemon, `567d4361`) and **`AMFIPass 1.4.1`**
- Added `3.0.0-rc.6` patchset & safety rules: Slimmed 3802 Metal (`#1191`), Full 3802/31001 Coexistence (`4eb141cc`), Split Legacy GCN (`04df2cb9`), pre-rc.6 3802 `unpatch_required` warning (`afe8325c`), legacy APFS workaround removal (`24e48951`), nonfatal disklabel handling (`cb6fe325`), and `MacBook4,1` / `MacPro3,1` profiles.

### Wave-1 Dreams Implemented & Verified
- **`OCLP-SYNC-01` (`src/manifest.rs`):** Zero-Python clean-room compiler for upstream `constants.py` + `model_array.py` -> SHA-256 & constant-time HMAC-SHA256 signed `oclp_v3_manifest.json`.
- **`OCLP-RSI-02` (`src/efi_builder.rs::run_parity_oracle`):** Differential OpenCore `1.0.6` Plist Parity Oracle validating 28 SMBIOS x OS combinations in **`0.75 ms` (`28/28 PASS`)**.
- **`OCLP-DREAM-04` (`src/sys_patch.rs::stage_dual_slot_efi`):** Atomic `.tmp` + SHA-256 readback Dual-Slot EFI-A/B swap (`EFI/OC_NCSP_LAST_GOOD`) with auto-heal and 1-command `--rollback`.

### Security & Bug-Fixes (`sHeriFF` + Triple-Council)
- Unified Version-SSOT (`3.0.0-rc.6-nala.2`) across root `VERSION`, `rust-core/VERSION`, `Cargo.toml`, `lib.rs`, HTTP headers, UI, and docs.
- Added constant-time comparison (`security::ct_eq`) for HMAC/SHA-256 checks.
- Added HTTP request-smuggling protection (`Transfer-Encoding` & duplicate/malformed `Content-Length` rejected with `HTTP 400`), full RFC 3986 percent-decoding with NUL rejection, `Cache-Control: no-store`, and `Permissions-Policy`.
- Expanded Stdio MCP Server from `12` to **`14` tools** (`+oclp_compile_manifest`, `+oclp_parity_oracle`).

## `v3.0.0-rc.5-nala.1` / `v3.0.0-nala.6.6.6` (2026-11-21 – 2026-12-02)
- Initial 100% Pure Safe Rust control-plane (`#![forbid(unsafe_code)]`, 0 Crates, 0% Python), OpenCore `1.0.6` EFI synthesizer, Dry-Run Root-Patch planner, NCSP v2.5 snapshot guardian, 12-tool MCP server, Offline AAA Cockpit (`127.0.0.1:18796`), and 5-language Caveman Guide.
