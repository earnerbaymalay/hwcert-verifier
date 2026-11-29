# Contributing to HWCert Verifier

1. Run `node scripts/test-verifier.mjs` to ensure `verifier.js` matches `hwcert/crates/cert-gen` byte-for-byte.
2. Keep `index.html` and `verifier.js` zero-build and offline-capable (`file://` and GitHub Pages compatible).
3. Follow Conventional Commits (`fix(verifier): preserve serde_json float literals`).
