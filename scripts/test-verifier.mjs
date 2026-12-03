import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import verifier from '../verifier.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');

function parseCliArgs(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--cert' && argv[i + 1]) {
      opts.cert = argv[++i];
    } else if (argv[i] === '--pub' && argv[i + 1]) {
      opts.pub = argv[++i];
    }
  }
  return opts;
}

async function runCustomCertCheck(certFile, pubFile) {
  const rawCert = fs.readFileSync(certFile, 'utf8');
  const pubHex = pubFile ? fs.readFileSync(pubFile, 'utf8').trim() : '';
  const res = await verifier.verifyCertificateJson(rawCert, pubHex);
  assert.equal(res.valid, true, `Certificate ${certFile} failed verification: ${res.error || 'invalid signature'}`);
  if (pubHex) {
    assert.equal(res.pubkeyMatchesEmbedded, true, 'Provided public key does not match embedded certificate key');
  }
  console.log(`[OK] Verified ${certFile} (${res.formattedType}) cleanly.`);
}

async function run() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.cert) {
    await runCustomCertCheck(opts.cert, opts.pub);
    return;
  }

  const certPath = path.join(repoRoot, 'examples', 'sample-hardware-cert.json');
  const pubPath = path.join(repoRoot, 'examples', 'sample-hardware-cert.pub');

  const rawCert = fs.readFileSync(certPath, 'utf8');
  const pubHex = fs.readFileSync(pubPath, 'utf8').trim();

  // 1. Real diagbox HardwareAttestation cert verifies cleanly
  const res1 = await verifier.verifyCertificateJson(rawCert, pubHex);
  assert.equal(res1.valid, true, `Expected valid diagbox cert, got error: ${res1.error}`);
  assert.equal(res1.formattedType, 'HardwareAttestation');
  assert.equal(res1.pubkeyMatchesEmbedded, true);

  // 2. Preserves .0 float literals in canonical payload (e.g. 12.0, 32.0, 1024.0)
  assert.match(res1.canonicalPayload, /"utilization_percent":12\.0/);
  assert.match(res1.canonicalPayload, /"total_gb":32\.0/);
  assert.match(res1.canonicalPayload, /"capacity_gb":1024\.0/);

  // 3. Re-ordered object keys and arbitrary whitespace still canonicalize to identical signed bytes
  const parsed = JSON.parse(rawCert);
  const reorderedJson = `{
    "signature": "${parsed.signature}",
    "public_key": "${parsed.public_key}",
    "id": "${parsed.id}",
    "cert_type": "HardwareAttestation",
    "subject": "Hardware Attestation",
    "issuer": "HWCert",
    "issued_at": "${parsed.issued_at}",
    "expires_at": "${parsed.expires_at}",
    "payload": {
      "stress_results": null,
      "generated_at": "${parsed.payload.generated_at}",
      "hardware_inventory": {
        "memory": { "total_gb": 32.0, "swap_total_gb": 8.0, "available_gb": 24.0 },
        "cpu": {
          "utilization_percent": 12.0,
          "physical_cores": 10,
          "logical_cores": 12,
          "brand": "12th Gen Intel(R) Core(TM) i7-1265U",
          "base_frequency_mhz": 2688
        },
        "storage": [
          {
            "smart_healthy": true,
            "model": "NVMe Samsung MZVL21T0HCLR",
            "interface": "NVMe PCIe Gen4",
            "capacity_gb": 1024.0
          }
        ],
        "system": {
          "product_name": "Surface Pro 9",
          "os_version": "24H2 (26100)",
          "os_name": "Windows 11 Pro",
          "manufacturer": "Microsoft Corporation",
          "kernel_version": "10.0.26100",
          "hostname": "palexus-sp9"
        }
      },
      "firmware_report": null,
      "benchmark_results": null
    }
  }`;
  const resReordered = await verifier.verifyCertificateJson(reorderedJson, '');
  assert.equal(resReordered.valid, true, 'Re-indented / key-reordered diagbox cert must verify');

  // 4. Base64 public key input also verifies
  const pubBase64 = Buffer.from(pubHex, 'hex').toString('base64');
  const resB64 = await verifier.verifyCertificateJson(rawCert, pubBase64);
  assert.equal(resB64.valid, true, 'Base64-encoded 32-byte public key must verify');

  // 5. Tampered payload fails verification
  const tampered = rawCert.replace('"total_gb": 32.0', '"total_gb": 64.0');
  const resTampered = await verifier.verifyCertificateJson(tampered, pubHex);
  assert.equal(resTampered.valid, false, 'Tampered payload must fail Ed25519 verification');

  // 6. Wrong public key fails verification
  const wrongKey = '00'.repeat(32);
  const resWrongKey = await verifier.verifyCertificateJson(rawCert, wrongKey);
  assert.equal(resWrongKey.valid, false, 'Wrong public key must fail Ed25519 verification');

  // 7. Detached signature verification against canonical payload string
  const resDetached = await verifier.verifyDetachedSignature(
    res1.canonicalPayload,
    parsed.signature,
    pubHex
  );
  assert.equal(resDetached.valid, true, 'Detached signature on canonical payload must verify');

  console.log('[OK] All 7 HWCert verifier end-to-end checks passed against real diagbox test vector.');
}

run().catch(err => {
  console.error(err);
  process.exit(1);
});
