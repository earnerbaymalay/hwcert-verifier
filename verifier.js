/**
 * HWCert Certificate & Ed25519 Signature Verifier
 *
 * Matches `hwcert/crates/cert-gen/src/{lib.rs,hardware_cert.rs,ed25519_keys.rs}`:
 *   - `cert-gen` signs `serde_json::to_vec(&cert.payload)` (NOT the outer Certificate struct)
 *   - `serde_json::Value::Object` uses `BTreeMap<String, Value>` (UTF-8 lexicographical key order)
 *   - Floating-point numbers ending in `.0` (e.g. `32.0`, `1024.0`) are preserved in `serde_json`
 *   - `public_key` (32 bytes) and `signature` (64 bytes) are hex-encoded (base64 also accepted here)
 */
(function (root, factory) {
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = factory();
  } else {
    root.HWCertVerifier = factory();
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const utf8Encoder = new TextEncoder();

  function compareUtf8(a, b) {
    if (a === b) return 0;
    const ba = utf8Encoder.encode(a);
    const bb = utf8Encoder.encode(b);
    const len = Math.min(ba.length, bb.length);
    for (let i = 0; i < len; i++) {
      if (ba[i] !== bb[i]) return ba[i] - bb[i];
    }
    return ba.length - bb.length;
  }

  /**
   * Minimal RFC 8259 raw-token JSON parser that preserves exact numeric literals
   * (such as `12.0`, `32.0`, `1024.0` produced by Rust `serde_json`) while decoding
   * string keys/values so canonical re-serialization matches `serde_json::to_vec(&Value)`.
   */
  function parseRawJson(input) {
    const src = String(input).replace(/^\uFEFF/, '');
    let pos = 0;
    const len = src.length;

    function skipWs() {
      while (pos < len) {
        const c = src.charCodeAt(pos);
        if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
          pos++;
        } else {
          break;
        }
      }
    }

    function parseStringToken() {
      const start = pos;
      if (src[pos] !== '"') {
        throw new Error(`Expected '"' at offset ${pos}`);
      }
      pos++;
      while (pos < len) {
        const ch = src[pos];
        if (ch === '\\') {
          pos += 2;
          continue;
        }
        if (ch === '"') {
          pos++;
          const raw = src.slice(start, pos);
          return { kind: 'string', value: JSON.parse(raw), raw };
        }
        pos++;
      }
      throw new Error('Unterminated JSON string');
    }

    function parseNumberToken() {
      const start = pos;
      if (src[pos] === '-') pos++;
      if (pos >= len) throw new Error('Unexpected end in number');
      if (src[pos] === '0') {
        pos++;
      } else if (src[pos] >= '1' && src[pos] <= '9') {
        while (pos < len && src[pos] >= '0' && src[pos] <= '9') pos++;
      } else {
        throw new Error(`Invalid number at offset ${pos}`);
      }
      if (pos < len && src[pos] === '.') {
        pos++;
        if (pos >= len || src[pos] < '0' || src[pos] > '9') {
          throw new Error(`Invalid fraction in number at offset ${pos}`);
        }
        while (pos < len && src[pos] >= '0' && src[pos] <= '9') pos++;
      }
      if (pos < len && (src[pos] === 'e' || src[pos] === 'E')) {
        pos++;
        if (pos < len && (src[pos] === '+' || src[pos] === '-')) pos++;
        if (pos >= len || src[pos] < '0' || src[pos] > '9') {
          throw new Error(`Invalid exponent in number at offset ${pos}`);
        }
        while (pos < len && src[pos] >= '0' && src[pos] <= '9') pos++;
      }
      const raw = src.slice(start, pos);
      JSON.parse(raw);
      return { kind: 'number', raw };
    }

    function parseValue() {
      skipWs();
      if (pos >= len) throw new Error('Unexpected end of JSON input');
      const ch = src[pos];
      if (ch === '"') return parseStringToken();
      if (ch === '{') return parseObject();
      if (ch === '[') return parseArray();
      if (ch === 't' && src.slice(pos, pos + 4) === 'true') {
        pos += 4;
        return { kind: 'literal', raw: 'true' };
      }
      if (ch === 'f' && src.slice(pos, pos + 5) === 'false') {
        pos += 5;
        return { kind: 'literal', raw: 'false' };
      }
      if (ch === 'n' && src.slice(pos, pos + 4) === 'null') {
        pos += 4;
        return { kind: 'literal', raw: 'null' };
      }
      if (ch === '-' || (ch >= '0' && ch <= '9')) {
        return parseNumberToken();
      }
      throw new Error(`Unexpected token '${ch}' at offset ${pos}`);
    }

    function parseArray() {
      pos++; // '['
      skipWs();
      const items = [];
      if (pos < len && src[pos] === ']') {
        pos++;
        return { kind: 'array', items };
      }
      while (pos < len) {
        items.push(parseValue());
        skipWs();
        if (src[pos] === ',') {
          pos++;
          continue;
        }
        if (src[pos] === ']') {
          pos++;
          return { kind: 'array', items };
        }
        throw new Error(`Expected ',' or ']' at offset ${pos}`);
      }
      throw new Error('Unterminated JSON array');
    }

    function parseObject() {
      pos++; // '{'
      skipWs();
      const entries = [];
      if (pos < len && src[pos] === '}') {
        pos++;
        return { kind: 'object', entries };
      }
      while (pos < len) {
        skipWs();
        if (src[pos] !== '"') {
          throw new Error(`Expected object key string at offset ${pos}`);
        }
        const keyTok = parseStringToken();
        skipWs();
        if (src[pos] !== ':') {
          throw new Error(`Expected ':' after key '${keyTok.value}' at offset ${pos}`);
        }
        pos++;
        const valNode = parseValue();
        entries.push({ key: keyTok.value, value: valNode });
        skipWs();
        if (src[pos] === ',') {
          pos++;
          continue;
        }
        if (src[pos] === '}') {
          pos++;
          return { kind: 'object', entries };
        }
        throw new Error(`Expected ',' or '}' at offset ${pos}`);
      }
      throw new Error('Unterminated JSON object');
    }

    const ast = parseValue();
    skipWs();
    if (pos !== len) {
      throw new Error(`Unexpected trailing characters at offset ${pos}`);
    }
    return ast;
  }

  function serializeCanonicalAst(node) {
    switch (node.kind) {
      case 'string':
        return JSON.stringify(node.value);
      case 'number':
      case 'literal':
        return node.raw;
      case 'array':
        return '[' + node.items.map(serializeCanonicalAst).join(',') + ']';
      case 'object': {
        // Match serde_json::Map (BTreeMap<String, Value>): last duplicate wins, sorted by UTF-8 bytes
        const dedup = new Map();
        for (const entry of node.entries) {
          dedup.set(entry.key, entry.value);
        }
        const keys = Array.from(dedup.keys()).sort(compareUtf8);
        return (
          '{' +
          keys
            .map(k => JSON.stringify(k) + ':' + serializeCanonicalAst(dedup.get(k)))
            .join(',') +
          '}'
        );
      }
      default:
        throw new Error(`Unknown AST node kind: ${node.kind}`);
    }
  }

  function extractCanonicalPayloadString(rawCertJson) {
    const rootAst = parseRawJson(rawCertJson);
    if (rootAst.kind !== 'object') {
      throw new Error('Certificate JSON must be a root JSON object');
    }
    let payloadNode = null;
    for (const entry of rootAst.entries) {
      if (entry.key === 'payload') {
        payloadNode = entry.value;
      }
    }
    if (!payloadNode) {
      throw new Error('Certificate JSON is missing required "payload" field');
    }
    return serializeCanonicalAst(payloadNode);
  }

  function decodeBytes(str, expectedLength, fieldLabel) {
    if (typeof str !== 'string') {
      throw new Error(`${fieldLabel} must be a hex or base64 string`);
    }
    const trimmed = str.trim().replace(/^0x/i, '');
    if (!trimmed) {
      throw new Error(`${fieldLabel} is empty`);
    }

    let bytes;
    const expectedHexLen = expectedLength * 2;
    if (trimmed.length === expectedHexLen && /^[0-9a-fA-F]+$/.test(trimmed)) {
      bytes = new Uint8Array(expectedLength);
      for (let i = 0; i < expectedHexLen; i += 2) {
        bytes[i / 2] = parseInt(trimmed.slice(i, i + 2), 16);
      }
    } else {
      // Try standard or URL-safe Base64
      const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
      const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(padded)) {
        throw new Error(
          `Invalid ${fieldLabel}: expected ${expectedHexLen}-character hex (or base64) for ${expectedLength} bytes`
        );
      }
      if (typeof atob === 'function') {
        const bin = atob(padded);
        bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      } else if (typeof Buffer !== 'undefined') {
        bytes = new Uint8Array(Buffer.from(padded, 'base64'));
      } else {
        throw new Error('No base64 decoder available in this environment');
      }
    }

    if (bytes.length !== expectedLength) {
      throw new Error(
        `Invalid ${fieldLabel} length: expected ${expectedLength} bytes, got ${bytes.length}`
      );
    }
    return bytes;
  }

  async function verifyEd25519Bytes(signatureBytes, messageBytes, publicKeyBytes) {
    // 1. Native WebCrypto Ed25519 (offline, zero external dependencies; Chrome/Edge/Firefox/Safari/Node 20+)
    const subtle =
      typeof globalThis !== 'undefined' &&
      globalThis.crypto &&
      globalThis.crypto.subtle
        ? globalThis.crypto.subtle
        : null;

    if (subtle) {
      try {
        const cryptoKey = await subtle.importKey(
          'raw',
          publicKeyBytes,
          { name: 'Ed25519' },
          false,
          ['verify']
        );
        return await subtle.verify(
          { name: 'Ed25519' },
          cryptoKey,
          signatureBytes,
          messageBytes
        );
      } catch (webCryptoErr) {
        const msg = String(webCryptoErr && webCryptoErr.message ? webCryptoErr.message : webCryptoErr);
        const unsupported =
          webCryptoErr.name === 'NotSupportedError' ||
          /Ed25519|Unrecognized name|not supported/i.test(msg);
        if (!unsupported) {
          return false;
        }
      }
    }

    // 2. Fallback for older browsers lacking WebCrypto Ed25519
    const noble = await import('https://cdn.jsdelivr.net/npm/@noble/ed25519@2.1.0/+esm');
    return await noble.verifyAsync(signatureBytes, messageBytes, publicKeyBytes);
  }

  function formatCertificateType(certType) {
    if (typeof certType === 'string') return certType;
    if (certType && typeof certType === 'object' && typeof certType.Custom === 'string') {
      return `Custom (${certType.Custom})`;
    }
    return JSON.stringify(certType);
  }

  async function verifyCertificateJson(rawCertJson, externalPubkeyStr) {
    try {
      const cleaned = String(rawCertJson).replace(/^\uFEFF/, '').trim();
      if (!cleaned) {
        return { valid: false, error: 'Certificate JSON is empty' };
      }

      const cert = JSON.parse(cleaned);
      if (!cert || typeof cert !== 'object' || Array.isArray(cert)) {
        return { valid: false, error: 'Certificate must be a JSON object' };
      }
      if (!cert.signature || typeof cert.signature !== 'string') {
        return { valid: false, error: 'Certificate is missing hex/base64 "signature" field' };
      }

      const effectivePubkeyStr =
        externalPubkeyStr && externalPubkeyStr.trim().length > 0
          ? externalPubkeyStr.trim()
          : cert.public_key;

      if (!effectivePubkeyStr || typeof effectivePubkeyStr !== 'string') {
        return { valid: false, error: 'Public key is required (32-byte hex or base64)' };
      }

      const publicKeyBytes = decodeBytes(effectivePubkeyStr, 32, 'public key');
      const signatureBytes = decodeBytes(cert.signature, 64, 'signature');
      const canonicalPayload = extractCanonicalPayloadString(cleaned);
      const payloadBytes = utf8Encoder.encode(canonicalPayload);

      const valid = await verifyEd25519Bytes(signatureBytes, payloadBytes, publicKeyBytes);

      let pubkeyMatchesEmbedded = true;
      if (cert.public_key && typeof cert.public_key === 'string') {
        try {
          const embeddedBytes = decodeBytes(cert.public_key, 32, 'embedded public_key');
          pubkeyMatchesEmbedded = embeddedBytes.every((b, idx) => b === publicKeyBytes[idx]);
        } catch (_) {
          pubkeyMatchesEmbedded = false;
        }
      }

      const expired =
        cert.expires_at ? new Date(cert.expires_at).getTime() < Date.now() : false;

      return {
        valid,
        cert,
        canonicalPayload,
        formattedType: formatCertificateType(cert.cert_type),
        pubkeyMatchesEmbedded,
        expired
      };
    } catch (err) {
      return {
        valid: false,
        error: err && err.message ? err.message : String(err)
      };
    }
  }

  async function verifyDetachedSignature(dataString, signatureStr, pubkeyStr) {
    try {
      const publicKeyBytes = decodeBytes(pubkeyStr, 32, 'public key');
      const signatureBytes = decodeBytes(signatureStr, 64, 'signature');
      const dataBytes = utf8Encoder.encode(String(dataString));
      const valid = await verifyEd25519Bytes(signatureBytes, dataBytes, publicKeyBytes);
      return { valid };
    } catch (err) {
      return {
        valid: false,
        error: err && err.message ? err.message : String(err)
      };
    }
  }

  /**
   * Real signed `diagbox cert --cert-type hardware` test vector
   * Seed: "hwcert-verifier-sample-test-vector-v1" (BLAKE3 -> Ed25519 SigningKey)
   * Verified with `diagbox verify --cert sample-hardware-cert.json --pubkey sample-hardware-cert.pub`
   */
  const SAMPLE_DIAGBOX_CERT_JSON = `{
  "id": "0b1160c6-56d1-4209-8516-a66efbf49b93",
  "cert_type": "HardwareAttestation",
  "subject": "Hardware Attestation",
  "issuer": "HWCert",
  "issued_at": "2026-11-29T09:36:49.894688200Z",
  "expires_at": "2027-11-29T09:36:49.894690400Z",
  "public_key": "9a0e862440aaaa43d943a03fdc17a0bb4d986ef9ff6298810807ff23b687f9e3",
  "signature": "07ed9764e16da68d88a8d66f5689181fd821559ca0742fe1fc87c7af1817b978c164004e8737768cbb172f22e5f19a5cf31bf433b1f3ea82a50e2ea03197900b",
  "payload": {
    "benchmark_results": null,
    "firmware_report": null,
    "generated_at": "2026-11-29T09:36:49.876615900Z",
    "hardware_inventory": {
      "cpu": {
        "base_frequency_mhz": 2688,
        "brand": "12th Gen Intel(R) Core(TM) i7-1265U",
        "logical_cores": 12,
        "physical_cores": 10,
        "utilization_percent": 12.0
      },
      "memory": {
        "available_gb": 24.0,
        "swap_total_gb": 8.0,
        "total_gb": 32.0
      },
      "storage": [
        {
          "capacity_gb": 1024.0,
          "interface": "NVMe PCIe Gen4",
          "model": "NVMe Samsung MZVL21T0HCLR",
          "smart_healthy": true
        }
      ],
      "system": {
        "hostname": "palexus-sp9",
        "kernel_version": "10.0.26100",
        "manufacturer": "Microsoft Corporation",
        "os_name": "Windows 11 Pro",
        "os_version": "24H2 (26100)",
        "product_name": "Surface Pro 9"
      }
    },
    "stress_results": null
  },
  "qr_code": null,
  "pdf_data": null
}`;

  const SAMPLE_DIAGBOX_PUBKEY =
    '9a0e862440aaaa43d943a03fdc17a0bb4d986ef9ff6298810807ff23b687f9e3';

  return {
    compareUtf8,
    parseRawJson,
    serializeCanonicalAst,
    extractCanonicalPayloadString,
    decodeBytes,
    verifyEd25519Bytes,
    formatCertificateType,
    verifyCertificateJson,
    verifyDetachedSignature,
    SAMPLE_DIAGBOX_CERT_JSON,
    SAMPLE_DIAGBOX_PUBKEY
  };
});
