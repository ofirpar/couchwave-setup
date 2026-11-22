/* Small end-to-end encryption for sending settings from the phone to the TV through a public relay.
   The key travels only inside the QR code link (after the #), so the relay never sees it.
   Cipher: SHA-256 in counter mode for the keystream, HMAC-SHA-256 for integrity. Plain ES5 so old TVs run it. */
var CwCrypto = (function () {
  var K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];

  function sha256(bytes) {
    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var l = bytes.length, withPad = ((l + 9 + 63) >> 6) << 6, m = new Uint8Array(withPad), i, j;
    m.set(bytes); m[l] = 0x80;
    var bits = l * 8;
    m[withPad - 4] = bits >>> 24; m[withPad - 3] = bits >>> 16; m[withPad - 2] = bits >>> 8; m[withPad - 1] = bits;
    m[withPad - 5] = Math.floor(l / 0x20000000);
    var w = new Array(64);
    for (i = 0; i < withPad; i += 64) {
      for (j = 0; j < 16; j++) w[j] = (m[i + 4 * j] << 24) | (m[i + 4 * j + 1] << 16) | (m[i + 4 * j + 2] << 8) | m[i + 4 * j + 3];
      for (j = 16; j < 64; j++) {
        var a = w[j - 15], b = w[j - 2];
        var s0 = ((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3);
        var s1 = ((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) | 0;
      }
      var A = H[0], B = H[1], C = H[2], D = H[3], E = H[4], F = H[5], G = H[6], Hh = H[7];
      for (j = 0; j < 64; j++) {
        var S1 = ((E >>> 6) | (E << 26)) ^ ((E >>> 11) | (E << 21)) ^ ((E >>> 25) | (E << 7));
        var ch = (E & F) ^ (~E & G);
        var t1 = (Hh + S1 + ch + K[j] + w[j]) | 0;
        var S0 = ((A >>> 2) | (A << 30)) ^ ((A >>> 13) | (A << 19)) ^ ((A >>> 22) | (A << 10));
        var maj = (A & B) ^ (A & C) ^ (B & C);
        var t2 = (S0 + maj) | 0;
        Hh = G; G = F; F = E; E = (D + t1) | 0; D = C; C = B; B = A; A = (t1 + t2) | 0;
      }
      H[0] = (H[0] + A) | 0; H[1] = (H[1] + B) | 0; H[2] = (H[2] + C) | 0; H[3] = (H[3] + D) | 0;
      H[4] = (H[4] + E) | 0; H[5] = (H[5] + F) | 0; H[6] = (H[6] + G) | 0; H[7] = (H[7] + Hh) | 0;
    }
    var out = new Uint8Array(32);
    for (i = 0; i < 8; i++) { out[4 * i] = H[i] >>> 24; out[4 * i + 1] = H[i] >>> 16; out[4 * i + 2] = H[i] >>> 8; out[4 * i + 3] = H[i]; }
    return out;
  }
  function concat() {
    var n = 0, i; for (i = 0; i < arguments.length; i++) n += arguments[i].length;
    var o = new Uint8Array(n), p = 0;
    for (i = 0; i < arguments.length; i++) { o.set(arguments[i], p); p += arguments[i].length; }
    return o;
  }
  function hmac(key, msg) {
    var k = key.length > 64 ? sha256(key) : key, ik = new Uint8Array(64), ok = new Uint8Array(64);
    for (var i = 0; i < 64; i++) { var b = i < k.length ? k[i] : 0; ik[i] = b ^ 0x36; ok[i] = b ^ 0x5c; }
    return sha256(concat(ok, sha256(concat(ik, msg))));
  }
  function utf8(s) { var t = unescape(encodeURIComponent(s)), o = new Uint8Array(t.length); for (var i = 0; i < t.length; i++) o[i] = t.charCodeAt(i); return o; }
  function fromUtf8(b) { var s = ''; for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return decodeURIComponent(escape(s)); }
  function hex(b) { var s = ''; for (var i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16); return s; }
  function unhex(s) { var o = new Uint8Array(s.length / 2); for (var i = 0; i < o.length; i++) o[i] = parseInt(s.substr(i * 2, 2), 16); return o; }
  function b64(b) { var s = ''; for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s); }
  function unb64(s) { var t = atob(s), o = new Uint8Array(t.length); for (var i = 0; i < t.length; i++) o[i] = t.charCodeAt(i); return o; }
  function random(n) { var o = new Uint8Array(n); (window.crypto || window.msCrypto).getRandomValues(o); return o; }
  function keystream(key, nonce, n) {
    var out = new Uint8Array(n), ctr = new Uint8Array(4);
    for (var i = 0, blk = 0; i < n; blk++) {
      ctr[0] = blk >>> 24; ctr[1] = blk >>> 16; ctr[2] = blk >>> 8; ctr[3] = blk;
      var ks = sha256(concat(key, nonce, ctr));
      for (var j = 0; j < 32 && i < n; j++, i++) out[i] = ks[j];
    }
    return out;
  }
  function seal(keyHex, text) {
    var key = unhex(keyHex), nonce = random(12), pt = utf8(text), ks = keystream(key, nonce, pt.length), ct = new Uint8Array(pt.length);
    for (var i = 0; i < pt.length; i++) ct[i] = pt[i] ^ ks[i];
    var tag = hmac(key, concat(nonce, ct)).subarray(0, 16);
    return b64(concat(nonce, ct, tag));
  }
  function open(keyHex, data) {
    var key = unhex(keyHex), all = unb64(data);
    if (all.length < 29) throw new Error('bad message');
    var nonce = all.subarray(0, 12), ct = all.subarray(12, all.length - 16), tag = all.subarray(all.length - 16);
    var want = hmac(key, concat(nonce, ct)), diff = 0;
    for (var i = 0; i < 16; i++) diff |= want[i] ^ tag[i];
    if (diff) throw new Error('bad message');
    var ks = keystream(key, nonce, ct.length), pt = new Uint8Array(ct.length);
    for (i = 0; i < ct.length; i++) pt[i] = ct[i] ^ ks[i];
    return fromUtf8(pt);
  }
  return { sha256: sha256, hex: hex, random: random, seal: seal, open: open };
})();
