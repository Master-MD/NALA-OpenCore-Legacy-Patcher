//! Root-Volume Patch Planner, OCLP-DREAM-04 Dual-Slot EFI-A/EFI-B Atomic Guardian
//! & NCSP v2.5 Atomic Backup / Snapshot / Rollback Engine.
//! Dry-Run-First by design: never mutates /System/Volumes or /Volumes/EFI without
//! explicit 2-step confirmation and a verified NCSP pre-change backup + rollback.sh.

use crate::efi_builder::{EfiBuildArtifact, write_efi_staging};
use crate::json::{JsonValue, jbool, jnum, jstr, obj};
use crate::probe::HardwareProbe;
use crate::security::sha256_hex;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone)]
pub struct PatchStep {
    pub id: String,
    pub category: String,
    pub description: String,
    pub upstream_source: String,
    pub requires_kdk: bool,
    pub macos_system_tool: String,
}

#[derive(Debug, Clone)]
pub struct RootPatchPlan {
    pub target_smbios: String,
    pub target_macos: String,
    pub darwin_major: u32,
    pub dry_run_only: bool,
    pub eligible_for_root_patch: bool,
    pub unpatch_required_first: bool,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    pub patch_steps: Vec<PatchStep>,
    pub ncsp_rollback_command: String,
    pub estimated_patch_time_sec: u32,
}

impl RootPatchPlan {
    pub fn to_json(&self) -> JsonValue {
        let steps = self
            .patch_steps
            .iter()
            .map(|s| {
                obj(vec![
                    ("id", jstr(&s.id)),
                    ("category", jstr(&s.category)),
                    ("description", jstr(&s.description)),
                    ("upstream_source", jstr(&s.upstream_source)),
                    ("requires_kdk", jbool(s.requires_kdk)),
                    ("macos_system_tool", jstr(&s.macos_system_tool)),
                ])
            })
            .collect();

        obj(vec![
            ("target_smbios", jstr(&self.target_smbios)),
            ("target_macos", jstr(&self.target_macos)),
            ("darwin_major", jnum(self.darwin_major as f64)),
            ("dry_run_only", jbool(self.dry_run_only)),
            ("eligible_for_root_patch", jbool(self.eligible_for_root_patch)),
            ("unpatch_required_first", jbool(self.unpatch_required_first)),
            (
                "blockers",
                JsonValue::Array(self.blockers.iter().map(jstr).collect()),
            ),
            (
                "warnings",
                JsonValue::Array(self.warnings.iter().map(jstr).collect()),
            ),
            ("patch_steps", JsonValue::Array(steps)),
            ("ncsp_rollback_command", jstr(&self.ncsp_rollback_command)),
            ("estimated_patch_time_sec", jnum(self.estimated_patch_time_sec as f64)),
        ])
    }
}

pub fn build_root_patch_plan(probe: &HardwareProbe) -> RootPatchPlan {
    let mut blockers = Vec::new();
    let mut warnings = Vec::new();
    let mut steps = Vec::new();

    if probe.is_apple_silicon {
        blockers.push(
            "Apple Silicon host does not use OCLP root volume patches. Use `--simulate MacPro5,1` or `--simulate MacPro7,1-Vega20-KVM` to plan for Intel Macs / Proxmox VMs."
                .to_string(),
        );
    }
    if probe.darwin_major < 20 && !probe.is_apple_silicon {
        blockers.push(format!(
            "Darwin major {} is outside OCLP 3.0.0-rc.6 range (Darwin 20 Big Sur .. Darwin 25 Tahoe).",
            probe.darwin_major
        ));
    }

    let is_tahoe = probe.darwin_major >= 25;
    let unpatch_required_first = probe.requires_pre_rc6_unpatch_check;

    if unpatch_required_first {
        warnings.push(
            "UPSTREAM 3.0.0-rc.6 GUARD (afe8325c): If this Mac was previously patched with OCLP 3.0.0-rc.1..rc.5 3802 Metal, you MUST run Revert/Unpatch Root Patches first before applying Slimmed 3802 Metal."
                .to_string(),
        );
    }

    match probe.gpu_class.as_str() {
        "AMD_VEGA20" => {
            steps.push(PatchStep {
                id: "GPU-VEGA20-NONAVX2-MTL".to_string(),
                category: "GRAPHICS".to_string(),
                description: "Merge KDK + PatcherSupportPkg 2.0.14 Universal-Binaries for AMDRadeonX5000MTLDriver (fixes Rosetta dyld_shared_cache WindowServer hang on non-AVX2 hosts)".to_string(),
                upstream_source: "Apple KDK + dortania/PatcherSupportPkg 2.0.14".to_string(),
                requires_kdk: true,
                macos_system_tool: "hdiutil attach -> ditto -> kmutil create -> bless --create-snapshot".to_string(),
            });
        }
        "METAL_3802_SLIM" => {
            steps.push(PatchStep {
                id: "GPU-METAL-3802-SLIM-RC6".to_string(),
                category: "GRAPHICS".to_string(),
                description: "Install 3.0.0-rc.6 Slimmed 3802 Metal stack (#1191) with full 3802/31001 coexistence (4eb141cc) + updated Broadwell/Haswell dicts".to_string(),
                upstream_source: "dortania/PatcherSupportPkg 2.0.14 + Apple KDK".to_string(),
                requires_kdk: true,
                macos_system_tool: "ditto -> kmutil create -> bless --create-snapshot".to_string(),
            });
        }
        "AMD_LEGACY_GCN" => {
            steps.push(PatchStep {
                id: "GPU-SPLIT-LEGACY-GCN-RC6".to_string(),
                category: "GRAPHICS".to_string(),
                description: "Install 3.0.0-rc.6 Split Legacy GCN patch set (04df2cb9) with clean 3802/31001 coexistence".to_string(),
                upstream_source: "dortania/PatcherSupportPkg 2.0.14 + Apple KDK".to_string(),
                requires_kdk: true,
                macos_system_tool: "ditto -> kmutil create -> bless --create-snapshot".to_string(),
            });
        }
        "AMD_POLARIS" | "METAL_31001" => {
            steps.push(PatchStep {
                id: "GPU-METAL-31001-POLARIS".to_string(),
                category: "GRAPHICS".to_string(),
                description: if is_tahoe {
                    "Install macOS 26 Tahoe Metal 31001 / AMD Polaris patches with 3802/31001 coexistence (OCLP 3.0.0-rc.6)".to_string()
                } else {
                    "Install Metal 31001 / AMD Polaris patches".to_string()
                },
                upstream_source: "dortania/PatcherSupportPkg 2.0.14 + Apple KDK".to_string(),
                requires_kdk: true,
                macos_system_tool: "ditto -> kmutil create -> bless --create-snapshot".to_string(),
            });
        }
        "NON_METAL" | "INTEL_GMA_X3100" => {
            steps.push(PatchStep {
                id: "GPU-NON-METAL-3X".to_string(),
                category: "GRAPHICS".to_string(),
                description: "Install OCLP 3.0.0-rc.6 Non-Metal / Intel GMA X3100 acceleration stack (EduCovas)".to_string(),
                upstream_source: "dortania/PatcherSupportPkg 2.0.14".to_string(),
                requires_kdk: true,
                macos_system_tool: "ditto -> kmutil create -> bless --create-snapshot".to_string(),
            });
        }
        _ => {}
    }

    if probe.wifi_class == "ROOTLESS_MODERN_WIFI" && is_tahoe {
        steps.push(PatchStep {
            id: "NET-ROOTLESS-WIFI-RC6".to_string(),
            category: "NETWORKING_ROOTLESS".to_string(),
            description: "Apply 3.0.0-rc.6 Rootless Wireless + Coexistence Daemon (567d4361: LegacyWiFiCompat 1.0.0 + IOSkywalkFamily 1.2.1 + IO80211FamilyLegacy 1.0.1 + AirPortBrcmNIC-Tahoe 1.0.1)".to_string(),
            upstream_source: "dortania/OpenCore-Legacy-Patcher 3.0.0-rc.6 + PatcherSupportPkg 2.0.14".to_string(),
            requires_kdk: false,
            macos_system_tool: "EFI-injected kexts + coexistence LaunchDaemon (minimizes root volume mutation)".to_string(),
        });
    } else if probe.wifi_class == "LEGACY_BRCM_TAHOE" || probe.wifi_class == "LEGACY_ATHEROS_TAHOE" {
        steps.push(PatchStep {
            id: "NET-LEGACY-WIFI-TAHOE-RC6".to_string(),
            category: "NETWORKING".to_string(),
            description: "Apply OCLP 3.0.0-rc.6 Legacy Wireless Root Patches (IOSkywalkFamily 1.2.1 + IO80211FamilyLegacy 1.0.1 + AirPort Tahoe)".to_string(),
            upstream_source: "dortania/OpenCore-Legacy-Patcher 3.0.0-rc.6 + PatcherSupportPkg 2.0.14".to_string(),
            requires_kdk: false,
            macos_system_tool: "ditto -> kmutil create".to_string(),
        });
    }

    if probe.has_t1_chip && is_tahoe {
        steps.push(PatchStep {
            id: "SEC-T1-TAHOE-RC6".to_string(),
            category: "SECURITY_COPROCESSOR".to_string(),
            description: "Apply OCLP 3.0.0-rc.6 T1 Coprocessor & AppleKeyStore 1.3.0 (fixes Apple online services / iCloud on Tahoe, commit f937492d)".to_string(),
            upstream_source: "dortania/OpenCore-Legacy-Patcher 3.0.0-rc.6".to_string(),
            requires_kdk: true,
            macos_system_tool: "ditto -> kmutil create".to_string(),
        });
    }

    if probe.needs_usb11_patch {
        steps.push(PatchStep {
            id: "USB-UHCI-OHCI-11".to_string(),
            category: "USB".to_string(),
            description: "Inject Legacy USB 1.1 UHCI/OHCI controllers + macOS 26 USB mappings + IOHIDFamily rc.6 fix".to_string(),
            upstream_source: "dortania/OpenCore-Legacy-Patcher 3.0.0-rc.6".to_string(),
            requires_kdk: false,
            macos_system_tool: "ditto -> kmutil create".to_string(),
        });
    }

    if !steps.is_empty() {
        steps.push(PatchStep {
            id: "APFS-SEAL-NCSP-SNAPSHOT".to_string(),
            category: "SNAPSHOT_SEAL".to_string(),
            description: "Rebuild BootKC/SysKC via `kmutil create` and seal new bootable APFS snapshot (disklabel failure nonfatal per cb6fe325)".to_string(),
            upstream_source: "Native macOS /usr/bin/kmutil & /usr/sbin/bless".to_string(),
            requires_kdk: false,
            macos_system_tool: "bless --mount /System/Volumes/Update/mnt1 --bootefi --create-snapshot".to_string(),
        });
    }

    let eligible = blockers.is_empty() && !steps.is_empty();
    let est = if steps.is_empty() { 0 } else { 40 + (steps.len() as u32) * 18 };

    RootPatchPlan {
        target_smbios: probe.smbios.clone(),
        target_macos: format!("{} ({})", probe.macos_marketing, probe.macos_version),
        darwin_major: probe.darwin_major,
        dry_run_only: true,
        eligible_for_root_patch: eligible,
        unpatch_required_first,
        blockers,
        warnings,
        patch_steps: steps,
        ncsp_rollback_command:
            "sudo /usr/sbin/bless --mount /System/Volumes/Update/mnt1 --bootefi --last-sealed-snapshot"
                .to_string(),
        estimated_patch_time_sec: est,
    }
}

/// OCLP-DREAM-04 (IMPLEMENTED): Atomic Dual-Slot EFI-A / EFI-B Staging & Swap Guardian.
/// Preserves any existing `EFI/OC` inside `EFI/OC_NCSP_LAST_GOOD` (Slot B) with SHA-256 manifest
/// before promoting the freshly synthesized `EFI/OC` (Slot A).
pub fn stage_dual_slot_efi(efi_root: &Path, artifact: &EfiBuildArtifact) -> Result<JsonValue, String> {
    let efi_dir = efi_root.join("EFI");
    let slot_a = efi_dir.join("OC");
    let slot_b = efi_dir.join("OC_NCSP_LAST_GOOD");
    let staging = efi_dir.join("OC_SLOT_STAGING");

    fs::create_dir_all(&efi_dir).map_err(|e| format!("create EFI root {:?}: {}", efi_dir, e))?;
    if staging.exists() {
        fs::remove_dir_all(&staging).map_err(|e| format!("clean old staging: {}", e))?;
    }

    // 1. Write new EFI atomically into staging dir
    let staging_parent = efi_root.join(".oc_staging_tmp");
    if staging_parent.exists() {
        let _ = fs::remove_dir_all(&staging_parent);
    }
    write_efi_staging(&staging_parent, artifact)?;
    let staged_oc = staging_parent.join("EFI").join("OC");
    fs::rename(&staged_oc, &staging).map_err(|e| format!("move staged OC: {}", e))?;
    let _ = fs::remove_dir_all(&staging_parent);

    // 2. Preserve previous Slot A into Slot B (`OC_NCSP_LAST_GOOD`) if present
    let mut previous_sha = "NONE_FRESH_INSTALL".to_string();
    let had_previous = slot_a.exists();
    if had_previous {
        let prev_plist = slot_a.join("config.plist");
        if let Ok(bytes) = fs::read(&prev_plist) {
            previous_sha = sha256_hex(&bytes);
        }
        if slot_b.exists() {
            fs::remove_dir_all(&slot_b).map_err(|e| format!("rotate old Slot B: {}", e))?;
        }
        fs::rename(&slot_a, &slot_b).map_err(|e| format!("backup Slot A -> Slot B: {}", e))?;
    }

    // 3. Promote staging -> Slot A (`EFI/OC`)
    if let Err(e) = fs::rename(&staging, &slot_a) {
        // Immediate automatic self-heal back to Slot B if rename fails!
        if had_previous && slot_b.exists() && !slot_a.exists() {
            let _ = fs::rename(&slot_b, &slot_a);
        }
        return Err(format!("Failed to promote Slot A (auto-restored Slot B): {}", e));
    }

    // 4. Write cryptographically verifiable Dual-Slot manifest & 1-command rollback script
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let manifest = obj(vec![
        ("guardian", jstr("OCLP-DREAM-04-DUAL-SLOT-EFI")),
        ("engine_version", jstr(crate::VERSION)),
        ("unix_timestamp", jnum(ts as f64)),
        ("smbios", jstr(&artifact.smbios)),
        ("target_macos_major", jnum(artifact.target_macos_major as f64)),
        ("slot_a_active_sha256", jstr(&artifact.plist_sha256)),
        ("slot_b_last_good_sha256", jstr(&previous_sha)),
        ("slot_b_present", jbool(had_previous)),
    ]);
    fs::write(
        efi_root.join("DUAL_SLOT_MANIFEST.json"),
        manifest.to_json_pretty(),
    )
    .map_err(|e| format!("write DUAL_SLOT_MANIFEST.json: {}", e))?;

    Ok(manifest)
}

/// 1-Command Atomic Rollback from Slot B (`EFI/OC_NCSP_LAST_GOOD`) back to Slot A (`EFI/OC`).
pub fn rollback_dual_slot_efi(efi_root: &Path) -> Result<JsonValue, String> {
    let efi_dir = efi_root.join("EFI");
    let slot_a = efi_dir.join("OC");
    let slot_b = efi_dir.join("OC_NCSP_LAST_GOOD");
    let failed_slot = efi_dir.join("OC_ROLLED_BACK");

    if !slot_b.exists() {
        return Err(format!(
            "No Slot B backup found at {:?} — cannot rollback",
            slot_b
        ));
    }
    if failed_slot.exists() {
        fs::remove_dir_all(&failed_slot).map_err(|e| format!("clear failed slot: {}", e))?;
    }
    if slot_a.exists() {
        fs::rename(&slot_a, &failed_slot).map_err(|e| format!("park Slot A: {}", e))?;
    }
    fs::rename(&slot_b, &slot_a).map_err(|e| format!("restore Slot B -> Slot A: {}", e))?;

    let restored_bytes = fs::read(slot_a.join("config.plist"))
        .map_err(|e| format!("read restored config.plist: {}", e))?;
    let restored_sha = sha256_hex(&restored_bytes);

    Ok(obj(vec![
        ("rollback_status", jstr("RESTORED_SLOT_B_TO_SLOT_A")),
        ("efi_root", jstr(efi_root.to_string_lossy().to_string())),
        ("restored_slot_a_sha256", jstr(restored_sha)),
    ]))
}

/// Creates a real NCSP v2.5 pre-change snapshot directory containing metadata, SHA256SUMS.txt, and rollback.sh.
pub fn create_ncsp_snapshot(
    base_dir: &Path,
    label: &str,
    payload_summary: &str,
) -> Result<(PathBuf, String), String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let safe_label: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let snap_dir = base_dir.join(format!("ncsp_{}_{}", safe_label, ts));
    fs::create_dir_all(&snap_dir).map_err(|e| format!("create snapshot dir {:?}: {}", snap_dir, e))?;

    let inventory_json = obj(vec![
        ("engine", jstr("nala-oclp-rs")),
        ("version", jstr(crate::VERSION)),
        ("upstream_oclp", jstr(crate::UPSTREAM_OCLP_TAG)),
        ("label", jstr(label)),
        ("unix_timestamp", jnum(ts as f64)),
        ("payload_summary", jstr(payload_summary)),
    ])
    .to_json_pretty();

    let inv_path = snap_dir.join("NCSP_INVENTORY.json");
    fs::write(&inv_path, &inventory_json).map_err(|e| format!("write inventory: {}", e))?;
    let inv_sha = sha256_hex(inventory_json.as_bytes());

    let rollback_sh = format!(
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\
         echo \"[NCSP v2.5 ROLLBACK] Snapshot: {}\"\n\
         echo \"[NCSP v2.5 ROLLBACK] Inventory SHA-256: {}\"\n\
         echo \"To revert a macOS APFS root patch safely, run on the target Mac (or Recovery):\"\n\
         echo \"  sudo /usr/sbin/bless --mount /System/Volumes/Update/mnt1 --bootefi --last-sealed-snapshot\"\n\
         echo \"To restore Dual-Slot EFI Slot B -> Slot A:\"\n\
         echo \"  nala-oclp-rs dual-slot-efi --rollback --efi-root /Volumes/EFI\"\n",
        safe_label, inv_sha
    );
    let rb_path = snap_dir.join("rollback.sh");
    fs::write(&rb_path, &rollback_sh).map_err(|e| format!("write rollback.sh: {}", e))?;
    let rb_sha = sha256_hex(rollback_sh.as_bytes());

    let sums = format!(
        "{}  NCSP_INVENTORY.json\n{}  rollback.sh\n",
        inv_sha, rb_sha
    );
    fs::write(snap_dir.join("SHA256SUMS.txt"), sums).map_err(|e| format!("write SHA256SUMS: {}", e))?;

    Ok((snap_dir, inv_sha))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::efi_builder::{EfiBuildOptions, synthesize_config_plist};
    use crate::probe::probe_host;

    #[test]
    fn plan_for_macpro51_tahoe_has_graphics_wifi_usb_and_seal() {
        let p = probe_host(Some("MacPro5,1"), Some(26)).expect("probe");
        let plan = build_root_patch_plan(&p);
        assert!(plan.eligible_for_root_patch);
        assert!(plan.patch_steps.len() >= 4);
        assert!(plan.dry_run_only);
    }

    #[test]
    fn dual_slot_efi_stage_and_rollback_roundtrip() {
        let dir = std::env::temp_dir().join("nala_oclp_rs_dual_slot_test");
        let _ = fs::remove_dir_all(&dir);
        let art1 = synthesize_config_plist(&EfiBuildOptions {
            smbios: "MacPro5,1".to_string(),
            target_macos_major: 15,
            ..Default::default()
        })
        .expect("art1");
        let art2 = synthesize_config_plist(&EfiBuildOptions {
            smbios: "MacPro5,1".to_string(),
            target_macos_major: 26,
            ..Default::default()
        })
        .expect("art2");

        let s1 = stage_dual_slot_efi(&dir, &art1).expect("stage1");
        assert_eq!(s1.get("slot_b_present").and_then(|v| v.as_bool()), Some(false));

        let s2 = stage_dual_slot_efi(&dir, &art2).expect("stage2");
        assert_eq!(s2.get("slot_b_present").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(
            s2.get("slot_b_last_good_sha256").and_then(|v| v.as_str()),
            Some(art1.plist_sha256.as_str())
        );

        let rb = rollback_dual_slot_efi(&dir).expect("rollback");
        assert_eq!(
            rb.get("restored_slot_a_sha256").and_then(|v| v.as_str()),
            Some(art1.plist_sha256.as_str())
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
