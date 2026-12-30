# Contributing to `NALA-oclp-rs`

All contributions follow **`TheStandart`** and **`NCSP v2.5`**:

1. **Zero Unsafe & Zero External Crates:** Maintain `#![forbid(unsafe_code)]` and `std`-only `Cargo.toml` so cross-compilation and supply-chain verification stay instantaneous.
2. **Zero Compiler Warnings:** Every PR must pass `RUSTFLAGS="-D warnings" cargo test` and `RUSTFLAGS="-D warnings" cargo build --release`.
3. **Zero Upstream Conflicts:** Keep all Rust code isolated inside `rust-core/` so `upstream-3x-clean` (`dortania/OpenCore-Legacy-Patcher`) fast-forwards with 0 merge conflicts.
4. **Hard Pre-Push Gates:**
   - `nala-oclp-rs parity-oracle` (`100% PASS`)
   - `nala-oclp-rs audit-pii .` (`0` findings)
   - `nala-oclp-rs verify-plist` (native `plutil -lint: OK` on macOS)
   - Version-SSOT match across root `VERSION`, `rust-core/VERSION`, `Cargo.toml`, and `src/lib.rs`.
