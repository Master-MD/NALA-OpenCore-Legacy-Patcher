//! OCLP-SYNC-01 (IMPLEMENTED): Clean-Room Pure Safe Rust Dortania 3.x Manifest Compiler & Verifier.
//! Parses upstream `opencore_legacy_patcher/constants.py` and `datasets/model_array.py` directly
//! (zero Python execution!) into a deterministic JSON manifest sealed with FIPS 180-4 SHA-256
//! and RFC 2104 HMAC-SHA256 (verified via constant-time `ct_eq`).

use crate::json::{JsonValue, jbool, jnum, jstr, obj, parse_json};
use crate::security::{ct_eq, hmac_sha256_hex, sha256_hex};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const DEFAULT_SIGNING_CONTEXT: &[u8] = b"NALA-OCLP-RS-MANIFEST-V1-ZERO-DRIFT";

#[derive(Debug, Clone)]
pub struct CompiledManifest {
    pub schema_version: &'static str,
    pub engine_version: &'static str,
    pub constants_versions: BTreeMap<String, String>,
    pub supported_smbios: Vec<String>,
    pub payload_sha256: String,
    pub manifest_hmac_sha256: String,
}

impl CompiledManifest {
    pub fn to_json(&self) -> JsonValue {
        let mut ver_map = BTreeMap::new();
        for (k, v) in &self.constants_versions {
            ver_map.insert(k.clone(), jstr(v));
        }
        let smbios_arr = self.supported_smbios.iter().map(jstr).collect();
        obj(vec![
            ("schema_version", jstr(self.schema_version)),
            ("engine_version", jstr(self.engine_version)),
            ("version_count", jnum(self.constants_versions.len() as f64)),
            ("supported_smbios_count", jnum(self.supported_smbios.len() as f64)),
            ("constants_versions", JsonValue::Object(ver_map)),
            ("supported_smbios", JsonValue::Array(smbios_arr)),
            ("payload_sha256", jstr(&self.payload_sha256)),
            ("manifest_hmac_sha256", jstr(&self.manifest_hmac_sha256)),
        ])
    }
}

/// Clean-room parser for `constants.py` (`self.<key>_version: str = "<val>"`) without running Python.
pub fn parse_constants_py(content: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if !line.starts_with("self.") {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key_part = lhs
            .trim_start_matches("self.")
            .split(':')
            .next()
            .unwrap_or("")
            .trim();
        if !(key_part.ends_with("_version") || key_part == "fw_kext" || key_part == "apple_trackpad")
        {
            continue;
        }
        // Strip trailing inline Python comment outside quotes
        let rhs_trim = rhs.trim();
        if let Some(val) = extract_quoted_str(rhs_trim)
            && !val.is_empty()
            && !val.contains('{')
        {
            map.insert(key_part.to_string(), val);
        }
    }
    map
}

/// Clean-room parser for `SupportedSMBIOS = [ ... ]` inside `model_array.py`.
pub fn parse_supported_smbios(content: &str) -> Vec<String> {
    let mut models = Vec::new();
    let mut in_block = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with("SupportedSMBIOS") && line.contains('[') {
            in_block = true;
            continue;
        }
        if !in_block {
            continue;
        }
        if line.starts_with(']') {
            break;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some(val) = extract_quoted_str(line)
            && val.contains(',')
        {
            models.push(val);
        }
    }
    models
}

fn extract_quoted_str(s: &str) -> Option<String> {
    let first = s.find('"')?;
    let rest = &s[first + 1..];
    let second = rest.find('"')?;
    Some(rest[..second].to_string())
}

fn canonical_signing_bytes(versions: &BTreeMap<String, String>, smbios: &[String]) -> Vec<u8> {
    let mut buf = String::new();
    for (k, v) in versions {
        buf.push_str(k);
        buf.push('=');
        buf.push_str(v);
        buf.push('\n');
    }
    buf.push_str("---SMBIOS---\n");
    for m in smbios {
        buf.push_str(m);
        buf.push('\n');
    }
    buf.into_bytes()
}

pub fn compile_upstream_manifest(upstream_root: &Path) -> Result<CompiledManifest, String> {
    let const_path = upstream_root
        .join("opencore_legacy_patcher")
        .join("constants.py");
    let model_path = upstream_root
        .join("opencore_legacy_patcher")
        .join("datasets")
        .join("model_array.py");

    let const_src = fs::read_to_string(&const_path)
        .map_err(|e| format!("Failed to read upstream constants.py ({:?}): {}", const_path, e))?;
    let model_src = fs::read_to_string(&model_path)
        .map_err(|e| format!("Failed to read upstream model_array.py ({:?}): {}", model_path, e))?;

    let constants_versions = parse_constants_py(&const_src);
    let supported_smbios = parse_supported_smbios(&model_src);

    if constants_versions.is_empty() {
        return Err("Upstream constants.py yielded 0 version entries".to_string());
    }
    if supported_smbios.is_empty() {
        return Err("Upstream model_array.py yielded 0 SupportedSMBIOS entries".to_string());
    }

    let sign_bytes = canonical_signing_bytes(&constants_versions, &supported_smbios);
    let payload_sha256 = sha256_hex(&sign_bytes);
    let manifest_hmac_sha256 = hmac_sha256_hex(DEFAULT_SIGNING_CONTEXT, &sign_bytes);

    Ok(CompiledManifest {
        schema_version: "oclp-manifest-v1",
        engine_version: crate::VERSION,
        constants_versions,
        supported_smbios,
        payload_sha256,
        manifest_hmac_sha256,
    })
}

/// Verifies a previously compiled JSON manifest using constant-time SHA-256 & HMAC-SHA256 checks.
pub fn verify_manifest_file(path: &Path) -> Result<JsonValue, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("read {:?}: {}", path, e))?;
    let val = parse_json(&raw)?;

    let mut versions = BTreeMap::new();
    let v_obj = val
        .get("constants_versions")
        .and_then(|v| v.as_object())
        .ok_or("manifest missing constants_versions")?;
    for (k, v) in v_obj {
        if let Some(s) = v.as_str() {
            versions.insert(k.clone(), s.to_string());
        }
    }

    let smbios_arr = val
        .get("supported_smbios")
        .and_then(|v| v.as_array())
        .ok_or("manifest missing supported_smbios")?;
    let mut smbios = Vec::with_capacity(smbios_arr.len());
    for item in smbios_arr {
        if let Some(s) = item.as_str() {
            smbios.push(s.to_string());
        }
    }

    let expected_sha = val
        .get("payload_sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let expected_hmac = val
        .get("manifest_hmac_sha256")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let sign_bytes = canonical_signing_bytes(&versions, &smbios);
    let actual_sha = sha256_hex(&sign_bytes);
    let actual_hmac = hmac_sha256_hex(DEFAULT_SIGNING_CONTEXT, &sign_bytes);

    let sha_ok = ct_eq(actual_sha.as_bytes(), expected_sha.as_bytes());
    let hmac_ok = ct_eq(actual_hmac.as_bytes(), expected_hmac.as_bytes());

    Ok(obj(vec![
        ("path", jstr(path.to_string_lossy().to_string())),
        ("version_count", jnum(versions.len() as f64)),
        ("supported_smbios_count", jnum(smbios.len() as f64)),
        ("sha256_ok", jbool(sha_ok)),
        ("hmac_constant_time_ok", jbool(hmac_ok)),
        ("overall_pass", jbool(sha_ok && hmac_ok)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_room_parser_extracts_versions_and_smbios() {
        let sample_const = r#"
            self.patcher_version: str = "3.0.0" # OCLP
            self.patcher_support_pkg_version: str = "2.0.14"
            self.opencore_version: str = "1.0.6"
            self.t1_key_store_tahoe_version: str = "1.3.0"
        "#;
        let sample_models = r#"
SupportedSMBIOS = [
    # Mac Pro
    "MacPro3,1",
    "MacPro5,1",
    # "iMacPro1,1",
]
"#;
        let v = parse_constants_py(sample_const);
        assert_eq!(v.get("patcher_support_pkg_version").map(|s| s.as_str()), Some("2.0.14"));
        assert_eq!(v.get("t1_key_store_tahoe_version").map(|s| s.as_str()), Some("1.3.0"));
        let m = parse_supported_smbios(sample_models);
        assert_eq!(m, vec!["MacPro3,1", "MacPro5,1"]);
    }
}
