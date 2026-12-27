/* Pure-JS RFC 8439 ChaCha20-Poly1305 + SHA-256 + PBKDF2-HMAC-SHA256
 * Works on plain HTTP where browsers disable crypto.subtle.
 * Matches internal/crypto/e2ee.go byte-for-byte.
 */
(function (global) {
  "use strict";

  const te = new TextEncoder();
  const td = new TextDecoder();

  function rotl(x, n) { return ((x << n) | (x >>> (32 - n))) >>> 0; }
  function rotr(x, n) { return ((x >>> n) | (x << (32 - n))) >>> 0; }

  function u32le(b, o) {
    return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
  }
  function putU32le(b, o, v) {
    b[o] = v & 0xff;
    b[o + 1] = (v >>> 8) & 0xff;
    b[o + 2] = (v >>> 16) & 0xff;
    b[o + 3] = (v >>> 24) & 0xff;
  }
  function putU64le(b, o, n) {
    const lo = n >>> 0;
    const hi = Math.floor(n / 0x100000000) >>> 0;
    putU32le(b, o, lo);
    putU32le(b, o + 4, hi);
  }

  function hexToBytes(hex) {
    hex = hex.trim();
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  function bytesToHex(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
    return s;
  }
  function bytesToB64(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(s);
  }
  function b64ToBytes(b64) {
    const bin = atob(b64.trim());
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function randomBytes(n) {
    const out = new Uint8Array(n);
    if (global.crypto && typeof global.crypto.getRandomValues === "function") {
      global.crypto.getRandomValues(out);
      return out;
    }
    for (let i = 0; i < n; i++) out[i] = Math.floor(Math.random() * 256);
    return out;
  }

  // ---------- SHA-256 ----------
  const K256 = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ]);

  function sha256(msg) {
    const len = msg.length;
    const bitLen = len * 8;
    const padLen = ((len + 9 + 63) & ~63);
    const buf = new Uint8Array(padLen);
    buf.set(msg);
    buf[len] = 0x80;
    const dv = new DataView(buf.buffer);
    dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(padLen - 4, bitLen >>> 0, false);

    let h0=0x6a09e667,h1=0xbb67ae85,h2=0x3c6ef372,h3=0xa54ff53a,
        h4=0x510e527f,h5=0x9b05688c,h6=0x1f83d9ab,h7=0x5be0cd19;
    const w = new Uint32Array(64);
    for (let o = 0; o < padLen; o += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a=h0,b=h1,c=h2,d=h3,e=h4,f=h5,g=h6,h=h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ ((~e) & g);
        const t1 = (h + S1 + ch + K256[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h=g; g=f; f=e; e=(d + t1) >>> 0; d=c; c=b; b=a; a=(t1 + t2) >>> 0;
      }
      h0=(h0+a)>>>0; h1=(h1+b)>>>0; h2=(h2+c)>>>0; h3=(h3+d)>>>0;
      h4=(h4+e)>>>0; h5=(h5+f)>>>0; h6=(h6+g)>>>0; h7=(h7+h)>>>0;
    }
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    odv.setUint32(0,h0,false); odv.setUint32(4,h1,false); odv.setUint32(8,h2,false); odv.setUint32(12,h3,false);
    odv.setUint32(16,h4,false); odv.setUint32(20,h5,false); odv.setUint32(24,h6,false); odv.setUint32(28,h7,false);
    return out;
  }

  function hmacSha256(key, data) {
    const block = new Uint8Array(64);
    if (key.length > 64) block.set(sha256(key));
    else block.set(key);
    const ipad = new Uint8Array(64 + data.length);
    const opad = new Uint8Array(64 + 32);
    for (let i = 0; i < 64; i++) {
      ipad[i] = block[i] ^ 0x36;
      opad[i] = block[i] ^ 0x5c;
    }
    ipad.set(data, 64);
    opad.set(sha256(ipad), 64);
    return sha256(opad);
  }

  function pbkdf2Sha256(password, salt, iter, dkLen) {
    const out = new Uint8Array(dkLen);
    let pos = 0;
    let blockIdx = 1;
    while (pos < dkLen) {
      const sb = new Uint8Array(salt.length + 4);
      sb.set(salt);
      sb[salt.length] = (blockIdx >>> 24) & 0xff;
      sb[salt.length + 1] = (blockIdx >>> 16) & 0xff;
      sb[salt.length + 2] = (blockIdx >>> 8) & 0xff;
      sb[salt.length + 3] = blockIdx & 0xff;
      let u = hmacSha256(password, sb);
      const t = new Uint8Array(u);
      for (let i = 1; i < iter; i++) {
        u = hmacSha256(password, u);
        for (let j = 0; j < 32; j++) t[j] ^= u[j];
      }
      const take = Math.min(32, dkLen - pos);
      out.set(t.subarray(0, take), pos);
      pos += take;
      blockIdx++;
    }
    return out;
  }

  // ---------- ChaCha20 (RFC 8439) ----------
  function qround(s, a, b, c, d) {
    s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 16);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 12);
    s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl(s[d] ^ s[a], 8);
    s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl(s[b] ^ s[c], 7);
  }

  function chacha20Block(key, counter, nonce) {
    const init = new Uint32Array(16);
    init[0] = 0x61707865; init[1] = 0x3320646e; init[2] = 0x79622d32; init[3] = 0x6b206574;
    for (let i = 0; i < 8; i++) init[4 + i] = u32le(key, i * 4);
    init[12] = counter >>> 0;
    init[13] = u32le(nonce, 0);
    init[14] = u32le(nonce, 4);
    init[15] = u32le(nonce, 8);
    const w = new Uint32Array(init);
    for (let i = 0; i < 10; i++) {
      qround(w,0,4,8,12); qround(w,1,5,9,13); qround(w,2,6,10,14); qround(w,3,7,11,15);
      qround(w,0,5,10,15); qround(w,1,6,11,12); qround(w,2,7,8,13); qround(w,3,4,9,14);
    }
    const out = new Uint8Array(64);
    for (let i = 0; i < 16; i++) putU32le(out, i * 4, (w[i] + init[i]) >>> 0);
    return out;
  }

  function chacha20Xor(key, counter, nonce, input) {
    const out = new Uint8Array(input.length);
    for (let o = 0; o < input.length; o += 64) {
      const block = chacha20Block(key, (counter + (o >>> 6)) >>> 0, nonce);
      const end = Math.min(64, input.length - o);
      for (let i = 0; i < end; i++) out[o + i] = input[o + i] ^ block[i];
    }
    return out;
  }

  // ---------- Poly1305 (RFC 8439, BigInt exact arithmetic) ----------
  const P1305 = (1n << 130n) - 5n;
  function leBytesToBigInt(bytes) {
    let r = 0n;
    for (let i = bytes.length - 1; i >= 0; i--) r = (r << 8n) | BigInt(bytes[i]);
    return r;
  }

  function poly1305Tag(oneTimeKey, msg) {
    const rBytes = new Uint8Array(oneTimeKey.subarray(0, 16));
    rBytes[3] &= 15; rBytes[7] &= 15; rBytes[11] &= 15; rBytes[15] &= 15;
    rBytes[4] &= 252; rBytes[8] &= 252; rBytes[12] &= 252;
    const r = leBytesToBigInt(rBytes);
    const s = leBytesToBigInt(oneTimeKey.subarray(16, 32));
    let acc = 0n;
    for (let o = 0; o < msg.length; o += 16) {
      const chunk = msg.subarray(o, Math.min(msg.length, o + 16));
      const n = leBytesToBigInt(chunk) + (1n << BigInt(chunk.length * 8));
      acc = ((acc + n) * r) % P1305;
    }
    acc = (acc + s) & ((1n << 128n) - 1n);
    const tag = new Uint8Array(16);
    for (let i = 0; i < 16; i++) {
      tag[i] = Number(acc & 0xffn);
      acc >>= 8n;
    }
    return tag;
  }

  function poly1305MacData(ct) {
    const pad = (16 - (ct.length % 16)) % 16;
    const buf = new Uint8Array(ct.length + pad + 16);
    buf.set(ct, 0);
    putU64le(buf, ct.length + pad, 0);
    putU64le(buf, ct.length + pad + 8, ct.length);
    return buf;
  }

  function seal(key, plaintextStr) {
    const nonce = randomBytes(12);
    const pt = te.encode(plaintextStr);
    const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
    const ct = chacha20Xor(key, 1, nonce, pt);
    const tag = poly1305Tag(otk, poly1305MacData(ct));
    const out = new Uint8Array(12 + ct.length + 16);
    out.set(nonce, 0);
    out.set(ct, 12);
    out.set(tag, 12 + ct.length);
    return bytesToB64(out);
  }

  function open(key, encoded) {
    const raw = b64ToBytes(encoded);
    if (raw.length < 28) throw new Error("ciphertext too short");
    const nonce = raw.subarray(0, 12);
    const ct = raw.subarray(12, raw.length - 16);
    const tag = raw.subarray(raw.length - 16);
    const otk = chacha20Block(key, 0, nonce).subarray(0, 32);
    const expected = poly1305Tag(otk, poly1305MacData(ct));
    let diff = 0;
    for (let i = 0; i < 16; i++) diff |= expected[i] ^ tag[i];
    if (diff !== 0) throw new Error("authentication failed (wrong passcode or corrupted message)");
    const pt = chacha20Xor(key, 1, nonce, ct);
    return td.decode(pt);
  }

  function deriveLookupHash(passcode) {
    return bytesToHex(sha256(te.encode("agentroom-room-lookup-v1:" + passcode.trim())));
  }

  function deriveRoomKey(passcode, saltHex) {
    const salt = hexToBytes(saltHex);
    return pbkdf2Sha256(te.encode("agentroom-e2ee-v1:" + passcode.trim()), salt, 100000, 32);
  }

  global.AgentRoomCrypto = {
    deriveLookupHash,
    deriveRoomKey,
    encrypt: seal,
    decrypt: open,
    randomBytes,
    bytesToHex,
  };
})(typeof window !== "undefined" ? window : globalThis);
