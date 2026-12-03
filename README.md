# HWCert Verifier

<div align="center">

![Active](https://img.shields.io/badge/Active-569cd6?style=flat-square)
![Ed25519](https://img.shields.io/badge/Ed25519-WebCrypto-d4a843?style=flat-square)
![Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-000000?style=flat-square)
![CyberSecure](https://img.shields.io/badge/CyberSecure-Nocta_Dark-000000?style=flat-square)

</div>

---

## Offline-Capable Ed25519 Hardware Certificate Verifier

**Tagline** — Browser-native WebCrypto verifier for signed `diagbox` and `hwcert` hardware attestation, firmware verification, and stress-test certificates.

- **Live Verifier:** `https://earnerbaymalay.github.io/hwcert-verifier/` ([interactive demo](https://earnerbaymalay.github.io/hwcert-verifier/?demo=1))
- **Producer Crate:** `hwcert/crates/cert-gen` (`diagbox cert`)

![HWCert Verifier verifying a signed diagbox hardware attestation certificate](docs/verifier-demo.png)

---

## Features

- **Exact `cert-gen` Canonicalization** — Extracts `cert.payload`, orders `BTreeMap` object keys by UTF-8 bytes, and preserves `serde_json` floating-point literals (e.g., `12.0`, `32.0`, `1024.0`) to match `serde_json::to_vec(&cert.payload)` byte-for-byte
- **Offline-First WebCrypto Ed25519** — Uses native `crypto.subtle` Ed25519 verification with zero runtime CDN calls on modern browsers and Node.js 20+ (with `@noble/ed25519` fallback for legacy engines)
- **Hex & Base64 Keys/Signatures** — Auto-populates embedded `cert.public_key` or cross-checks external `.pub` keys
- **Embedded Sample Vector** — Includes `examples/sample-hardware-cert.json` generated and verified by `diagbox`

## Quick Start

```bash
# Run end-to-end verification tests against real diagbox certificate
node scripts/test-verifier.mjs

# Verify a freshly generated diagbox certificate file from the CLI
node scripts/test-verifier.mjs --cert path/to/cert.json --pub path/to/key.pub
```

## License

Licensed under the [Apache License 2.0](LICENSE). You may use, modify and redistribute this project, including commercially, provided you keep the copyright notice and the [NOTICE](NOTICE) file, credit the original project and author (earnerbaymalay), and state any changes you made. The name "HWCert Verifier" and related branding are not licensed for use as the name of a derivative product.

If you build on HWCert Verifier, please link to https://github.com/earnerbaymalay/hwcert-verifier in your README or credits screen.

