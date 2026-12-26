/*
 * SHA3-256 (FIPS 202) for the q-sentinel research site.
 * Small, dependency-free implementation using BigInt lanes.
 * Used to compute the envelope body digest and audit-chain hashes live.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.QSSha3 = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const MASK64 = (1n << 64n) - 1n;
  const RATE = 136; // SHA3-256 rate in bytes (1088 bits)

  const RC = [
    0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
    0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
    0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
    0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
    0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
    0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
  ];

  // Rotation offsets indexed by x + 5*y.
  const ROT = [
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
  ];

  function rotl(v, n) {
    if (n === 0) return v & MASK64;
    const s = BigInt(n);
    return ((v << s) | (v >> (64n - s))) & MASK64;
  }

  function keccakF(a) {
    const b = new Array(25);
    const c = new Array(5);
    const d = new Array(5);
    for (let round = 0; round < 24; round++) {
      // theta
      for (let x = 0; x < 5; x++) {
        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
      }
      for (let x = 0; x < 5; x++) {
        d[x] = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
      }
      for (let i = 0; i < 25; i++) a[i] ^= d[i % 5];

      // rho + pi
      for (let y = 0; y < 5; y++) {
        for (let x = 0; x < 5; x++) {
          b[y + 5 * ((2 * x + 3 * y) % 5)] = rotl(a[x + 5 * y], ROT[x + 5 * y]);
        }
      }

      // chi
      for (let y = 0; y < 5; y++) {
        for (let x = 0; x < 5; x++) {
          a[x + 5 * y] =
            b[x + 5 * y] ^ ((~b[((x + 1) % 5) + 5 * y] & MASK64) & b[((x + 2) % 5) + 5 * y]);
          a[x + 5 * y] &= MASK64;
        }
      }

      // iota
      a[0] ^= RC[round];
      a[0] &= MASK64;
    }
  }

  function absorbBlock(a, block) {
    for (let i = 0; i < RATE; i++) {
      const byte = block[i] || 0;
      if (byte) {
        const lane = Math.floor(i / 8);
        a[lane] ^= BigInt(byte) << BigInt(8 * (i % 8));
      }
    }
    keccakF(a);
  }

  /**
   * @param {Uint8Array|string} input
   * @returns {Uint8Array} 32-byte digest
   */
  function sha3_256(input) {
    const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
    const a = new Array(25).fill(0n);

    let offset = 0;
    while (offset + RATE <= bytes.length) {
      absorbBlock(a, bytes.subarray(offset, offset + RATE));
      offset += RATE;
    }

    const last = new Uint8Array(RATE);
    last.set(bytes.subarray(offset));
    last[bytes.length - offset] ^= 0x06;
    last[RATE - 1] ^= 0x80;
    absorbBlock(a, last);

    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i++) {
      const lane = a[Math.floor(i / 8)];
      out[i] = Number((lane >> BigInt(8 * (i % 8))) & 0xffn);
    }
    return out;
  }

  function toHex(bytes) {
    let hex = "";
    for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, "0");
    return hex;
  }

  function sha3_256Hex(input) {
    return toHex(sha3_256(input));
  }

  function hexToBytes(hex) {
    const clean = hex.replace(/\s+/g, "");
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  function concatBytes(...parts) {
    let total = 0;
    for (const p of parts) total += p.length;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const p of parts) {
      out.set(p, offset);
      offset += p.length;
    }
    return out;
  }

  function u32be(n) {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, n >>> 0, false);
    return b;
  }

  function u64le(n) {
    const b = new Uint8Array(8);
    const view = new DataView(b.buffer);
    view.setUint32(0, Number(BigInt(n) & 0xffffffffn), true);
    view.setUint32(4, Number((BigInt(n) >> 32n) & 0xffffffffn), true);
    return b;
  }

  /**
   * Audit hash exactly as src/audit.rs::compute_hash:
   * SHA3-256(prev_hash_bytes || seq_le || ts_le || event || 0x1f || detail)
   */
  function auditHash(prevHex, seq, ts, event, detail) {
    const prev = hexToBytes(prevHex);
    if (prev.length !== 32) throw new Error("prev hash must be 32 bytes");
    const message = concatBytes(
      prev,
      u64le(seq),
      u64le(ts),
      new TextEncoder().encode(event),
      new Uint8Array([0x1f]),
      new TextEncoder().encode(detail)
    );
    return toHex(sha3_256(message));
  }

  return { sha3_256, sha3_256Hex, toHex, hexToBytes, concatBytes, u32be, auditHash };
});
