# Security Policy (`sHeriFF` + `NCSP v2.5`) — `v3.0.0-rc.6-nala.2`

## Hardened Design Guarantees
- **100% Pure Safe Rust (`#![forbid(unsafe_code)]`)** with **0 external crates** (`std`-only).
- **Zero-Python / Zero-Node.js / Zero-Telemetry** runtime footprint (`589 KB` stripped binary).
- **Dry-Run-First & Dual-Slot Safety Lock:** Root-volume patching defaults to read-only planning. EFI writes use atomic `.tmp` + SHA-256 readback + `EFI/OC_NCSP_LAST_GOOD` Dual-Slot backup (`OCLP-DREAM-04`) with 1-command `--rollback`.
- **Constant-Time Cryptography:** Pure Safe Rust FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, and constant-time byte comparison (`security::ct_eq`) eliminate timing side-channels when verifying upstream manifests and payloads.
- **5-Layer HTTP & CLI Shield (`SEC-01..SEC-05`):**
  - `SEC-01`: Strict SSRF block (loopback, IPv6 `[::1]`, RFC1918, link-local, metadata endpoints blocked for outbound payload fetches).
  - `SEC-02`: XSS / HTML / XML / CSS-breakout sanitization on all dynamic outputs.
  - `SEC-03`: Path-traversal (`..`), NUL-byte, and shell-injection rejection (strict argument-array execution, RFC 3986 percent-decoding with NUL rejection).
  - `SEC-04`: 10 MiB hard HTTP body cap (`HTTP 413`), HTTP request-smuggling rejection (`Transfer-Encoding` or duplicate/malformed `Content-Length` rejected with `HTTP 400`), and per-IP sliding-window rate limiter (`HTTP 429`).
  - `SEC-05`: Hardened HTTP headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Permissions-Policy`, strict `Content-Security-Policy`, `X-NALA-Version`).
- **Zero-PII Gate:** Built-in `nala-oclp-rs audit-pii .` verifies zero personal identifiers, private IPs, SSH/RSA keys, or API tokens in source and documentation.
