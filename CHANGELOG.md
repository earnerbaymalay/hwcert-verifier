# Changelog

## [1.0.0] - 2026-12-04

### Added
- **WebCrypto Ed25519 Verifier**: Static offline-capable browser and Node.js 20+ verifier (`index.html`, `verifier.js`) using native `crypto.subtle` Ed25519 (with `@noble/ed25519` fallback), exact `cert-gen` canonicalization (UTF-8 `BTreeMap` key order and preserved `.0` float literals), and hex/base64 key and signature support.
- **Interactive Demo & SEO**: `?demo=1` URL parameter in `index.html` to auto-load and verify `examples/sample-hardware-cert.json`, demo screenshot (`docs/verifier-demo.png`), and OpenGraph, Twitter Card, and JSON-LD metadata.
- **CLI Test Harness**: `scripts/test-verifier.mjs` with 7 automated end-to-end checks against real `diagbox` test vectors plus `--cert <path>` and `--pub <path>` flags for standalone CLI certificate verification.
- **Governance**: Added `.github/CODEOWNERS` and Dependabot / GitHub Pages CI workflows.

### Changed
- **Apache-2.0 Relicensing**: Relicensed from `MIT OR Apache-2.0` to `Apache-2.0` with `NOTICE` attribution terms and updated `README.md` license badge.

## [0.2.0] - 2026-11-29

### Fixed
- Fixed Ed25519 certificate verification to verify `cert.payload` (canonicalized to match `serde_json::to_vec(&cert.payload)` with UTF-8 `BTreeMap` key ordering and preserved `.0` float literals) instead of re-serializing the outer `Certificate` envelope.
- Switched primary Ed25519 engine to native offline WebCrypto (`crypto.subtle`) with `@noble/ed25519` fallback, supporting both hex and base64 keys/signatures and auto-filling `cert.public_key`.

### Added
- Real `diagbox`-generated signed test vector (`examples/sample-hardware-cert.json` + `.pub`) and one-click sample loader in UI.
- Automated Node.js test suite (`scripts/test-verifier.mjs`) and CI workflow.
