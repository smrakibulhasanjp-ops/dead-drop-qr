<p align="center">
  <img src="./assets/banner.svg" alt="Dead Drop QR — Offline Air-Gapped Encrypted QR Stream" width="100%">
</p>

# Dead Drop QR

**Air-gapped secret & file transfer via encrypted animated QR streams.**  
Move passwords, SSH keys, `.env` snippets, JSON configs, or small files (up to 64 KB) between devices using **only a screen and a camera** — **zero internet, zero servers, zero Bluetooth, zero CDNs, zero build step.**

---

## Why Dead Drop QR?

When you need to move a production `.env`, recovery phrase, WireGuard config, or SSH key onto an air-gapped machine or a phone without pasting it into Slack, email, AirDrop, or a cloud clipboard:

- **100% Air-Gapped Optical Channel** — Never touches Wi-Fi, LAN, Bluetooth, USB, or any backend server.
- **Optional AES-256-GCM Encryption** — Encrypts the payload in-browser via native Web Crypto (`PBKDF2-SHA256`, 100,000 iterations, random 16-byte salt + 12-byte IV) so shoulder-surfers or security cameras only see authenticated ciphertext.
- **Animated Multi-Frame Stream (`DD1`)** — Automatically splits larger secrets into numbered, out-of-order-resilient QR frames with live FPS, chunk size, error-correction (`L/M/Q/H`), Play/Pause, and frame scrubber controls.
- **Built-In Pure JS ISO/IEC 18004 QR Engine** — Zero external libraries or CDNs. Standards-compliant Byte-mode QR Versions 1–20 with full Reed-Solomon error correction and optimal mask penalty scoring.
- **One-Tab Loopback Simulator** — Test the complete encryption, chunking, randomized out-of-order reassembly, SHA-256 integrity check, and decryption pipeline without needing a second device.

---

## Quick Start (Zero Install)

### Option 1: Run Offline From a Single Folder
```bash
git clone https://github.com/your-username/dead-drop-qr.git
cd dead-drop-qr
# Open index.html directly in any modern browser — or serve locally:
python3 -m http.server 8080
```
Disconnect your Wi-Fi / Ethernet. Everything runs 100% locally.

### Option 2: Deploy Free on GitHub Pages
1. Push this repository to GitHub (the included `.nojekyll` keeps static assets untouched).
2. Open **Settings → Pages → Build and deployment → Source: Deploy from a branch (`main` / `/root`)**.
3. Open your GitHub Pages URL — you can also save the page for offline use.

---

## Protocol Packet Specification (`DD1`)

Every non-raw frame follows a strict, human-inspectable pipe-delimited ASCII format so frames can be captured in **any order** and verified end-to-end:

```text
DD1|<transfer_id>|<index>/<total>|<sha8>|<chunk>
```

| Field | Format | Purpose |
| :--- | :--- | :--- |
| `DD1` | Literal magic | Identifies Dead Drop QR Protocol v1 |
| `<transfer_id>` | 4 hex chars (e.g. `7F4A`) | Isolates concurrent or consecutive streams so stale frames never mix |
| `<index>/<total>` | 1-based integers (`3/12`) | Enables out-of-order capture and live chunk-matrix tracking |
| `<sha8>` | 8 hex chars | First 32 bits of `SHA-256(assembled_envelope)` for immediate integrity verification |
| `<chunk>` | Base64URL slice | Slice of the serialized envelope `P|<meta_b64url>|<data_b64url>` |

### Envelope Structure
Once all `total` frames are reassembled and `SHA-256` matches `<sha8>`, the envelope decodes as:
- `<meta_b64url>`: UTF-8 JSON `{ "k": "text"|"file", "enc": 0|1, "n"?: filename, "m"?: mime }`
- `<data_b64url>`: Raw payload bytes (if `enc: 0`) OR binary AES-256-GCM cipher envelope (if `enc: 1`):
  ```text
  [0xDD][0x01][16-byte PBKDF2 salt][12-byte GCM IV][ciphertext + 16-byte GCM auth tag]
  ```

---

## Security Model & Threat-Model FAQ

### What cryptographic primitives are used?
Only the browser's audited native **Web Crypto API (`crypto.subtle`)**:
- **Key Derivation**: `PBKDF2` with `SHA-256`, `100,000` iterations, random 16-byte salt per transmission.
- **Authenticated Encryption**: `AES-256-GCM` with random 12-byte IV and 128-bit authentication tag.
- **Integrity**: `SHA-256` over the full assembled stream envelope.

### Can I verify that zero network requests are ever made?
Yes — the entire app is **5 readable files** (`index.html`, `styles.css`, `qr-engine.js`, `crypto.js`, `app.js`) with **zero `<script src="https://...">` tags, zero fonts from Google, and zero `fetch()` / `XMLHttpRequest` calls**. Open Browser DevTools → Network tab to confirm `0 requests`.

### Why does live camera scanning require Chromium / Android / Safari 17+?
Dead Drop QR uses the browser's built-in `BarcodeDetector` API to stay 100% zero-dependency. If your browser does not expose `BarcodeDetector`, Receive Mode automatically degrades cleanly to the **Manual Frame Collector** (paste frames from any external QR scanner app) and the **Loopback Simulator**.

### What is NOT in the threat model?
- Compromised host OS / hardware keyloggers on either sending or receiving device.
- Weak passphrases (use the built-in random passphrase generator or a high-entropy shared secret).
- Browser extensions with active DOM read permissions (run in a clean/incognito profile with extensions disabled for high-security transfers).

---

## Project Structure

```text
dead-drop-qr/
├── index.html        # Single-page transceiver UI (Send & Receive modes)
├── styles.css        # Tactical dark instrument theme
├── qr-engine.js      # Zero-dependency ISO/IEC 18004 QR generator (V1–V20, L/M/Q/H)
├── crypto.js         # Native Web Crypto AES-256-GCM + PBKDF2 + SHA-256
├── app.js            # DD1 protocol chunker, stream player, BarcodeDetector & loopback
├── assets/
│   └── banner.svg    # Project banner
├── .nojekyll
├── .gitignore
└── LICENSE           # MIT (2026)
```

---

## License

[MIT License](./LICENSE) © 2026 Dead Drop QR Contributors.
