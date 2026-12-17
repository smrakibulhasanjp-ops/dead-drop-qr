/**
 * Dead Drop QR — Pure Web Crypto API Cryptographic Layer
 * AES-256-GCM + PBKDF2-SHA256 (100,000 iterations, 16-byte salt, 12-byte IV)
 * SHA-256 integrity digests & Base64URL binary codecs.
 */
(function (root) {
  'use strict';

  const PBKDF2_ITERATIONS = 100000;
  const SALT_BYTES = 16;
  const IV_BYTES = 12;
  const MAGIC_BYTE = 0xdd; // Dead Drop binary cipher envelope v1
  const VERSION_BYTE = 0x01;

  function getSubtle() {
    const c = typeof crypto !== 'undefined' ? crypto : null;
    if (!c || !c.subtle) {
      throw new Error(
        'Web Crypto API (crypto.subtle) is unavailable in this context. Open via HTTPS, localhost, or a local file:// URL.'
      );
    }
    return c;
  }

  function bytesToBase64Url(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let bin = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < arr.length; i += chunkSize) {
      const slice = arr.subarray(i, i + chunkSize);
      bin += String.fromCharCode.apply(null, slice);
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function base64UrlToBytes(str) {
    const clean = String(str).replace(/-/g, '+').replace(/_/g, '/');
    const pad = clean.length % 4 === 0 ? '' : '='.repeat(4 - (clean.length % 4));
    const bin = atob(clean + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function utf8ToBytes(text) {
    return new TextEncoder().encode(String(text));
  }

  function bytesToUtf8(bytes) {
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  }

  async function sha256Hex(input) {
    const c = getSubtle();
    const bytes = input instanceof Uint8Array ? input : utf8ToBytes(input);
    const digest = await c.subtle.digest('SHA-256', bytes);
    const view = new Uint8Array(digest);
    let hex = '';
    for (let i = 0; i < view.length; i++) {
      hex += view[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  async function sha256Short(input, len) {
    const full = await sha256Hex(input);
    return full.slice(0, len || 8);
  }

  async function deriveAesKey(passphrase, salt, usages) {
    const c = getSubtle();
    const baseKey = await c.subtle.importKey(
      'raw',
      utf8ToBytes(passphrase),
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );
    return c.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt,
        iterations: PBKDF2_ITERATIONS,
        hash: 'SHA-256',
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      usages
    );
  }

  /**
   * Encrypt Uint8Array plaintext with AES-256-GCM + PBKDF2-SHA256.
   * Output binary layout: [0xDD, 0x01, salt(16), iv(12), ciphertext+tag(N+16)]
   */
  async function encryptBytes(plainBytes, passphrase) {
    if (!passphrase || !String(passphrase).length) {
      throw new Error('Passphrase is required for AES-256-GCM encryption.');
    }
    const c = getSubtle();
    const salt = new Uint8Array(SALT_BYTES);
    const iv = new Uint8Array(IV_BYTES);
    c.getRandomValues(salt);
    c.getRandomValues(iv);

    const key = await deriveAesKey(passphrase, salt, ['encrypt']);
    const cipherBuf = await c.subtle.encrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      key,
      plainBytes
    );
    const cipherBytes = new Uint8Array(cipherBuf);
    const envelope = new Uint8Array(2 + SALT_BYTES + IV_BYTES + cipherBytes.length);
    envelope[0] = MAGIC_BYTE;
    envelope[1] = VERSION_BYTE;
    envelope.set(salt, 2);
    envelope.set(iv, 2 + SALT_BYTES);
    envelope.set(cipherBytes, 2 + SALT_BYTES + IV_BYTES);
    return envelope;
  }

  /**
   * Decrypt AES-256-GCM binary envelope back into Uint8Array plaintext.
   */
  async function decryptBytes(envelopeBytes, passphrase) {
    if (!passphrase || !String(passphrase).length) {
      throw new Error('Enter passphrase to decrypt.');
    }
    const env = envelopeBytes instanceof Uint8Array ? envelopeBytes : new Uint8Array(envelopeBytes);
    const minLen = 2 + SALT_BYTES + IV_BYTES + 16;
    if (env.length < minLen || env[0] !== MAGIC_BYTE || env[1] !== VERSION_BYTE) {
      throw new Error('Invalid or corrupted Dead Drop encrypted envelope.');
    }
    const salt = env.subarray(2, 2 + SALT_BYTES);
    const iv = env.subarray(2 + SALT_BYTES, 2 + SALT_BYTES + IV_BYTES);
    const ciphertext = env.subarray(2 + SALT_BYTES + IV_BYTES);

    const c = getSubtle();
    const key = await deriveAesKey(passphrase, salt, ['decrypt']);
    try {
      const plainBuf = await c.subtle.decrypt(
        { name: 'AES-GCM', iv, tagLength: 128 },
        key,
        ciphertext
      );
      return new Uint8Array(plainBuf);
    } catch (_err) {
      throw new Error('Decryption failed — incorrect passphrase or tampered payload.');
    }
  }

  function generateTransferId() {
    const alphabet = '0123456789ABCDEF';
    const rand = new Uint8Array(4);
    if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
      crypto.getRandomValues(rand);
    } else {
      for (let i = 0; i < 4; i++) rand[i] = Math.floor(Math.random() * 256);
    }
    let out = '';
    for (let i = 0; i < 4; i++) out += alphabet[rand[i] & 0x0f];
    return out;
  }

  function generatePassphrase() {
    const words = [
      'cobalt', 'quartz', 'cipher', 'signal', 'velvet', 'anchor',
      'prism', 'zenith', 'falcon', 'vector', 'granite', 'harbor',
      'orbit', 'timber', 'copper', 'beacon', 'matrix', 'solstice',
      'tundra', 'ember', 'phosphor', 'nebula', 'vertex', 'kestrel',
    ];
    const rand = new Uint8Array(5);
    crypto.getRandomValues(rand);
    const picked = [];
    for (let i = 0; i < 4; i++) {
      picked.push(words[rand[i] % words.length]);
    }
    const num = (rand[4] % 90) + 10;
    return `${picked.join('-')}-${num}`;
  }

  const DeadDropCrypto = {
    PBKDF2_ITERATIONS,
    SALT_BYTES,
    IV_BYTES,
    bytesToBase64Url,
    base64UrlToBytes,
    utf8ToBytes,
    bytesToUtf8,
    sha256Hex,
    sha256Short,
    encryptBytes,
    decryptBytes,
    generateTransferId,
    generatePassphrase,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = DeadDropCrypto;
  } else {
    root.DeadDropCrypto = DeadDropCrypto;
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
