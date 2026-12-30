# Third-Party Notices & Upstream Attribution (`v3.0.0-rc.6-nala.2`)

This project is an independent 100% Pure Safe Rust control-plane, manifest compiler,
EFI synthesizer, parity oracle, root-patch planner, Dual-Slot EFI & NCSP v2.5
rollback guardian, and MCP/UI cockpit designed to interoperate with authentic
upstream binary payloads from:

1. **OpenCore Legacy Patcher (`dortania/OpenCore-Legacy-Patcher`, `v3.0.0-rc.6+` @ `5ef16760`)**
   - Authors: Dhinak G, Mykola Grymalyuk, EduCovas, ASentientBot, Jazzzny, herb2k & contributors
   - License: BSD-3-Clause
   - Role: Upstream `3.x` dataset definitions, macOS 26 Tahoe rootless wireless & Metal 3802/31001 patchsets, `LegacyWiFiCompat 1.0.0`, `AMFIPass 1.4.1`, and `AutoPkg-Assets.pkg`

2. **OpenCorePkg (`acidanthera/OpenCorePkg`, `v1.0.6`)**
   - License: BSD-3-Clause
   - Role: UEFI Bootloader `.efi` binaries (fetched directly from official releases, never rewritten in Rust)

3. **Acidanthera Kernel Extensions (`Lilu 1.7.2`, `WhateverGreen 1.7.1`, `CryptexFixup 1.0.5`, `RestrictEvents 1.1.7`, `FeatureUnlock 1.1.8`, `NVMeFix 1.1.3`, `BlueToolFixup 2.7.2`, `AirPortBrcmFixup 2.2.1`)**
   - License: BSD-3-Clause
   - Role: Native XNU Mach-O `.kext` binaries required by Apple's IOKit ABI

4. **PatcherSupportPkg (`dortania/PatcherSupportPkg`, `v2.0.14`)**
   - Role: Upstream legacy macOS Slimmed 3802 Metal, 31001/3802 Coexistence, Split Legacy GCN, Non-Metal & Tahoe Wireless support binaries
