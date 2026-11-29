# Changelog

## [0.2.0] - 2026-11-29

### Fixed
- Fixed Ed25519 certificate verification to verify `cert.payload` (canonicalized to match `serde_json::to_vec(&cert.payload)` with UTF-8 `BTreeMap` key ordering and preserved `.0` float literals) instead of re-serializing the outer `Certificate` envelope.
- Switched primary Ed25519 engine to native offline WebCrypto (`crypto.subtle`) with `@noble/ed25519` fallback, supporting both hex and base64 keys/signatures and auto-filling `cert.public_key`.

### Added
- Real `diagbox`-generated signed test vector (`examples/sample-hardware-cert.json` + `.pub`) and one-click sample loader in UI.
- Automated Node.js test suite (`scripts/test-verifier.mjs`) and CI workflow.
