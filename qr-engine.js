/**
 * Dead Drop QR — Standards-Compliant Pure JS QR Code Engine (ISO/IEC 18004)
 * Zero dependencies · Byte Mode · Versions 1–20 · Error Correction L/M/Q/H
 * Supports HTML5 Canvas and crisp SVG output with 4-module quiet zone.
 */
(function (root) {
  'use strict';

  // GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
  const GF_EXP = new Uint8Array(512);
  const GF_LOG = new Uint8Array(256);
  (function initGF() {
    let x = 1;
    for (let i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) {
      GF_EXP[i] = GF_EXP[i - 255];
    }
  })();

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  const RS_GEN_CACHE = new Map();
  function rsGeneratorPoly(degree) {
    if (RS_GEN_CACHE.has(degree)) return RS_GEN_CACHE.get(degree);
    let poly = new Uint8Array([1]);
    for (let i = 0; i < degree; i++) {
      const next = new Uint8Array(poly.length + 1);
      const factor = GF_EXP[i];
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], factor);
      }
      poly = next;
    }
    RS_GEN_CACHE.set(degree, poly);
    return poly;
  }

  function rsComputeRemainder(data, ecCount) {
    const gen = rsGeneratorPoly(ecCount);
    const rem = new Uint8Array(ecCount);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ rem[0];
      for (let j = 0; j < ecCount - 1; j++) {
        rem[j] = rem[j + 1] ^ gfMul(gen[j + 1], factor);
      }
      rem[ecCount - 1] = gfMul(gen[ecCount], factor);
    }
    return rem;
  }

  // Format indicator bits per EC level (ISO/IEC 18004 Table 12)
  const EC_FORMAT_BITS = { L: 1, M: 0, Q: 3, H: 2 };

  // Alignment pattern center coordinates for Versions 1..20
  const ALIGNMENT_COORDS = [
    null,
    [],
    [6, 18],
    [6, 22],
    [6, 26],
    [6, 30],
    [6, 34],
    [6, 22, 38],
    [6, 24, 42],
    [6, 26, 46],
    [6, 28, 50],
    [6, 30, 54],
    [6, 32, 58],
    [6, 34, 62],
    [6, 26, 46, 66],
    [6, 26, 48, 70],
    [6, 26, 50, 74],
    [6, 30, 54, 78],
    [6, 30, 56, 82],
    [6, 30, 58, 86],
    [6, 34, 62, 90],
  ];

  // ISO/IEC 18004 Table 9: [ecCWPerBlock, g1Blocks, g1DataCW, g2Blocks, g2DataCW]
  const EC_BLOCKS = [
    null,
    // V1
    { L: [7, 1, 19, 0, 0], M: [10, 1, 16, 0, 0], Q: [13, 1, 13, 0, 0], H: [17, 1, 9, 0, 0] },
    // V2
    { L: [10, 1, 34, 0, 0], M: [16, 1, 28, 0, 0], Q: [22, 1, 22, 0, 0], H: [28, 1, 16, 0, 0] },
    // V3
    { L: [15, 1, 55, 0, 0], M: [26, 1, 44, 0, 0], Q: [18, 2, 17, 0, 0], H: [22, 2, 13, 0, 0] },
    // V4
    { L: [20, 1, 80, 0, 0], M: [18, 2, 32, 0, 0], Q: [26, 2, 24, 0, 0], H: [16, 4, 9, 0, 0] },
    // V5
    { L: [26, 1, 108, 0, 0], M: [24, 2, 43, 0, 0], Q: [18, 2, 15, 2, 16], H: [22, 2, 11, 2, 12] },
    // V6
    { L: [18, 2, 68, 0, 0], M: [16, 4, 27, 0, 0], Q: [24, 4, 19, 0, 0], H: [28, 4, 15, 0, 0] },
    // V7
    { L: [20, 2, 78, 0, 0], M: [18, 4, 31, 0, 0], Q: [18, 2, 14, 4, 15], H: [26, 4, 13, 1, 14] },
    // V8
    { L: [24, 2, 97, 0, 0], M: [22, 2, 38, 2, 39], Q: [22, 4, 18, 2, 19], H: [26, 4, 14, 2, 15] },
    // V9
    { L: [30, 2, 116, 0, 0], M: [22, 3, 36, 2, 37], Q: [20, 4, 16, 4, 17], H: [24, 4, 12, 4, 13] },
    // V10
    { L: [18, 2, 68, 2, 69], M: [26, 4, 43, 1, 44], Q: [24, 6, 19, 2, 20], H: [28, 6, 15, 2, 16] },
    // V11
    { L: [20, 4, 81, 0, 0], M: [30, 1, 50, 4, 51], Q: [28, 4, 22, 4, 23], H: [24, 3, 12, 8, 13] },
    // V12
    { L: [24, 2, 92, 2, 93], M: [22, 6, 36, 2, 37], Q: [26, 4, 20, 6, 21], H: [28, 7, 14, 4, 15] },
    // V13
    { L: [26, 4, 107, 0, 0], M: [22, 8, 37, 1, 38], Q: [24, 8, 20, 4, 21], H: [22, 12, 11, 4, 12] },
    // V14
    { L: [30, 3, 115, 1, 116], M: [24, 4, 40, 5, 41], Q: [20, 11, 16, 5, 17], H: [24, 11, 12, 5, 13] },
    // V15
    { L: [22, 5, 87, 1, 88], M: [24, 5, 41, 5, 42], Q: [30, 5, 24, 7, 25], H: [24, 11, 12, 7, 13] },
    // V16
    { L: [24, 5, 98, 1, 99], M: [28, 7, 45, 3, 46], Q: [24, 15, 19, 2, 20], H: [30, 3, 15, 13, 16] },
    // V17
    { L: [28, 1, 107, 5, 108], M: [28, 10, 46, 1, 47], Q: [28, 1, 22, 15, 23], H: [28, 2, 14, 17, 15] },
    // V18
    { L: [30, 5, 120, 1, 121], M: [26, 9, 43, 4, 44], Q: [28, 17, 22, 1, 23], H: [28, 2, 14, 19, 15] },
    // V19
    { L: [28, 3, 113, 4, 114], M: [26, 3, 44, 11, 45], Q: [26, 17, 21, 4, 22], H: [26, 9, 13, 16, 14] },
    // V20
    { L: [28, 3, 107, 5, 108], M: [26, 3, 41, 13, 42], Q: [30, 15, 24, 5, 25], H: [28, 15, 15, 10, 16] },
  ];

  const MAX_VERSION = 20;

  function totalDataCodewords(version, ecLevel) {
    const [, g1B, g1D, g2B, g2D] = EC_BLOCKS[version][ecLevel];
    return g1B * g1D + g2B * g2D;
  }

  function byteCapacity(version, ecLevel) {
    const totalBits = totalDataCodewords(version, ecLevel) * 8;
    const headerBits = 4 + (version <= 9 ? 8 : 16);
    return Math.floor((totalBits - headerBits) / 8);
  }

  function selectVersion(byteLen, ecLevel, minVersion) {
    const start = Math.max(1, minVersion || 1);
    for (let v = start; v <= MAX_VERSION; v++) {
      if (byteLen <= byteCapacity(v, ecLevel)) return v;
    }
    throw new Error(
      `Payload (${byteLen} bytes) exceeds QR Version ${MAX_VERSION} (${ecLevel}) capacity (${byteCapacity(MAX_VERSION, ecLevel)} bytes).`
    );
  }

  function encodeDataCodewords(bytes, version, ecLevel) {
    const capCW = totalDataCodewords(version, ecLevel);
    const capBits = capCW * 8;
    const bits = [];

    function pushBits(val, count) {
      for (let i = count - 1; i >= 0; i--) {
        bits.push((val >>> i) & 1);
      }
    }

    // Mode indicator: Byte mode = 0100
    pushBits(0b0100, 4);
    // Character count indicator: 8 bits (V1..9), 16 bits (V10..26)
    pushBits(bytes.length, version <= 9 ? 8 : 16);
    // Data bytes
    for (let i = 0; i < bytes.length; i++) {
      pushBits(bytes[i], 8);
    }
    // Terminator (up to 4 zero bits)
    const term = Math.min(4, capBits - bits.length);
    pushBits(0, term);
    // Pad to byte boundary
    while (bits.length % 8 !== 0) bits.push(0);

    const out = new Uint8Array(capCW);
    const byteCount = bits.length / 8;
    for (let i = 0; i < byteCount; i++) {
      let b = 0;
      for (let j = 0; j < 8; j++) {
        b = (b << 1) | bits[i * 8 + j];
      }
      out[i] = b;
    }
    // Alternating pad codewords 0xEC, 0x11
    let padToggle = 0;
    for (let i = byteCount; i < capCW; i++) {
      out[i] = padToggle === 0 ? 0xec : 0x11;
      padToggle ^= 1;
    }
    return out;
  }

  function interleaveBlocks(dataCW, version, ecLevel) {
    const [ecLen, g1B, g1D, g2B, g2D] = EC_BLOCKS[version][ecLevel];
    const dataBlocks = [];
    const ecBlocks = [];
    let offset = 0;

    for (let i = 0; i < g1B; i++) {
      const slice = dataCW.subarray(offset, offset + g1D);
      dataBlocks.push(slice);
      ecBlocks.push(rsComputeRemainder(slice, ecLen));
      offset += g1D;
    }
    for (let i = 0; i < g2B; i++) {
      const slice = dataCW.subarray(offset, offset + g2D);
      dataBlocks.push(slice);
      ecBlocks.push(rsComputeRemainder(slice, ecLen));
      offset += g2D;
    }

    const totalCW = dataCW.length + (g1B + g2B) * ecLen;
    const result = new Uint8Array(totalCW);
    let idx = 0;
    const maxDataLen = Math.max(g1D, g2D);
    for (let i = 0; i < maxDataLen; i++) {
      for (let b = 0; b < dataBlocks.length; b++) {
        if (i < dataBlocks[b].length) {
          result[idx++] = dataBlocks[b][i];
        }
      }
    }
    for (let i = 0; i < ecLen; i++) {
      for (let b = 0; b < ecBlocks.length; b++) {
        result[idx++] = ecBlocks[b][i];
      }
    }
    return result;
  }

  function computeFormatBits(ecLevel, mask) {
    const data = (EC_FORMAT_BITS[ecLevel] << 3) | (mask & 7);
    let rem = data << 10;
    for (let i = 14; i >= 10; i--) {
      if ((rem >>> i) & 1) {
        rem ^= 0x537 << (i - 10);
      }
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function computeVersionBits(version) {
    let rem = version << 12;
    for (let i = 17; i >= 12; i--) {
      if ((rem >>> i) & 1) {
        rem ^= 0x1f25 << (i - 12);
      }
    }
    return (version << 12) | rem;
  }

  function buildBaseMatrix(version) {
    const size = 17 + 4 * version;
    const modules = new Uint8Array(size * size);
    const isFunc = new Uint8Array(size * size);

    function setFunc(r, c, dark) {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      const idx = r * size + c;
      modules[idx] = dark ? 1 : 0;
      isFunc[idx] = 1;
    }

    // Finder patterns + 1-module white separator
    function drawFinder(top, left) {
      for (let dr = -1; dr <= 7; dr++) {
        for (let dc = -1; dc <= 7; dc++) {
          const r = top + dr;
          const c = left + dc;
          if (r < 0 || c < 0 || r >= size || c >= size) continue;
          const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
          const onBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
          const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
          setFunc(r, c, inOuter && (onBorder || inCenter));
        }
      }
    }
    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      const dark = i % 2 === 0;
      setFunc(6, i, dark);
      setFunc(i, 6, dark);
    }

    // Alignment patterns
    const coords = ALIGNMENT_COORDS[version];
    for (let i = 0; i < coords.length; i++) {
      for (let j = 0; j < coords.length; j++) {
        const cr = coords[i];
        const cc = coords[j];
        // Skip the 3 corners overlapping finder patterns
        if (
          (i === 0 && j === 0) ||
          (i === 0 && j === coords.length - 1) ||
          (i === coords.length - 1 && j === 0)
        ) {
          continue;
        }
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dist = Math.max(Math.abs(dr), Math.abs(dc));
            setFunc(cr + dr, cc + dc, dist !== 1);
          }
        }
      }
    }

    // Reserve format info areas + fixed dark module
    for (let i = 0; i <= 8; i++) {
      if (i !== 6) {
        setFunc(8, i, false);
        setFunc(i, 8, false);
      }
    }
    for (let i = size - 8; i < size; i++) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
    setFunc(size - 8, 8, true); // Dark module

    // Version info for V7+
    if (version >= 7) {
      const vBits = computeVersionBits(version);
      for (let i = 0; i < 18; i++) {
        const dark = ((vBits >>> i) & 1) === 1;
        const a = Math.floor(i / 3);
        const b = size - 11 + (i % 3);
        setFunc(b, a, dark);
        setFunc(a, b, dark);
      }
    }

    return { size, modules, isFunc };
  }

  function placeDataBits(base, codewords) {
    const { size, modules, isFunc } = base;
    let bitIdx = 0;
    const totalBits = codewords.length * 8;
    let upward = true;

    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5; // Skip vertical timing column
      for (let step = 0; step < size; step++) {
        const r = upward ? size - 1 - step : step;
        for (let k = 0; k < 2; k++) {
          const c = right - k;
          const idx = r * size + c;
          if (!isFunc[idx]) {
            let bit = 0;
            if (bitIdx < totalBits) {
              bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
              bitIdx++;
            }
            modules[idx] = bit;
          }
        }
      }
      upward = !upward;
    }
  }

  function maskCondition(mask, r, c) {
    switch (mask) {
      case 0: return (r + c) % 2 === 0;
      case 1: return r % 2 === 0;
      case 2: return c % 3 === 0;
      case 3: return (r + c) % 3 === 0;
      case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
      case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
      case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
      case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
      default: return false;
    }
  }

  function writeFormatInfo(modules, size, ecLevel, mask) {
    const fBits = computeFormatBits(ecLevel, mask);
    const bit = (i) => (fBits >>> i) & 1;

    // Copy 1: around top-left finder
    const c1Row8 = [0, 1, 2, 3, 4, 5, 7, 8];
    for (let i = 0; i < 8; i++) {
      modules[8 * size + c1Row8[i]] = bit(14 - i);
    }
    const c1Col8 = [7, 5, 4, 3, 2, 1, 0];
    for (let i = 0; i < 7; i++) {
      modules[c1Col8[i] * size + 8] = bit(6 - i);
    }

    // Copy 2: bottom-left col 8 & top-right row 8
    for (let i = 0; i < 7; i++) {
      modules[(size - 1 - i) * size + 8] = bit(14 - i);
    }
    for (let i = 0; i < 8; i++) {
      modules[8 * size + (size - 8 + i)] = bit(7 - i);
    }
    modules[(size - 8) * size + 8] = 1;
  }

  function evaluatePenalty(modules, size) {
    let penalty = 0;

    // Rule 1: Adjacent modules in row/col of same color (5+ -> 3 + (len - 5))
    for (let r = 0; r < size; r++) {
      let runColor = modules[r * size];
      let runLen = 1;
      for (let c = 1; c < size; c++) {
        const v = modules[r * size + c];
        if (v === runColor) {
          runLen++;
        } else {
          if (runLen >= 5) penalty += 3 + (runLen - 5);
          runColor = v;
          runLen = 1;
        }
      }
      if (runLen >= 5) penalty += 3 + (runLen - 5);
    }
    for (let c = 0; c < size; c++) {
      let runColor = modules[c];
      let runLen = 1;
      for (let r = 1; r < size; r++) {
        const v = modules[r * size + c];
        if (v === runColor) {
          runLen++;
        } else {
          if (runLen >= 5) penalty += 3 + (runLen - 5);
          runColor = v;
          runLen = 1;
        }
      }
      if (runLen >= 5) penalty += 3 + (runLen - 5);
    }

    // Rule 2: 2x2 blocks of same color (+3 each)
    for (let r = 0; r < size - 1; r++) {
      for (let c = 0; c < size - 1; c++) {
        const v = modules[r * size + c];
        if (
          v === modules[r * size + c + 1] &&
          v === modules[(r + 1) * size + c] &&
          v === modules[(r + 1) * size + c + 1]
        ) {
          penalty += 3;
        }
      }
    }

    // Rule 3: Finder-like 1:1:3:1:1 patterns with 4 light modules on either side (+40)
    const patA = [1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0];
    const patB = [0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1];
    for (let r = 0; r < size; r++) {
      for (let c = 0; c <= size - 11; c++) {
        let matchA = true;
        let matchB = true;
        for (let k = 0; k < 11; k++) {
          const v = modules[r * size + c + k];
          if (v !== patA[k]) matchA = false;
          if (v !== patB[k]) matchB = false;
          if (!matchA && !matchB) break;
        }
        if (matchA) penalty += 40;
        if (matchB) penalty += 40;
      }
    }
    for (let c = 0; c < size; c++) {
      for (let r = 0; r <= size - 11; r++) {
        let matchA = true;
        let matchB = true;
        for (let k = 0; k < 11; k++) {
          const v = modules[(r + k) * size + c];
          if (v !== patA[k]) matchA = false;
          if (v !== patB[k]) matchB = false;
          if (!matchA && !matchB) break;
        }
        if (matchA) penalty += 40;
        if (matchB) penalty += 40;
      }
    }

    // Rule 4: Dark/light module balance
    let dark = 0;
    for (let i = 0; i < modules.length; i++) dark += modules[i];
    const pct = (dark * 100) / modules.length;
    const prev5 = Math.floor(Math.abs(pct - 50) / 5);
    penalty += prev5 * 10;

    return penalty;
  }

  /**
   * Generate a complete QR Code matrix from string or Uint8Array.
   * @param {string|Uint8Array} input
   * @param {{ ecLevel?: 'L'|'M'|'Q'|'H', minVersion?: number }} [opts]
   */
  function encode(input, opts) {
    const ecLevel = ((opts && opts.ecLevel) || 'M').toUpperCase();
    if (!EC_FORMAT_BITS.hasOwnProperty(ecLevel)) {
      throw new Error(`Invalid error correction level: ${ecLevel}`);
    }
    const bytes =
      input instanceof Uint8Array
        ? input
        : new TextEncoder().encode(String(input));

    const version = selectVersion(bytes.length, ecLevel, opts && opts.minVersion);
    const dataCW = encodeDataCodewords(bytes, version, ecLevel);
    const interleaved = interleaveBlocks(dataCW, version, ecLevel);
    const base = buildBaseMatrix(version);
    placeDataBits(base, interleaved);

    let bestMask = 0;
    let bestPenalty = Infinity;
    let bestModules = null;

    for (let mask = 0; mask < 8; mask++) {
      const candidate = new Uint8Array(base.modules);
      for (let r = 0; r < base.size; r++) {
        for (let c = 0; c < base.size; c++) {
          const idx = r * base.size + c;
          if (!base.isFunc[idx] && maskCondition(mask, r, c)) {
            candidate[idx] ^= 1;
          }
        }
      }
      writeFormatInfo(candidate, base.size, ecLevel, mask);
      const pen = evaluatePenalty(candidate, base.size);
      if (pen < bestPenalty) {
        bestPenalty = pen;
        bestMask = mask;
        bestModules = candidate;
      }
    }

    return {
      version,
      ecLevel,
      mask: bestMask,
      size: base.size,
      modules: bestModules,
      byteLength: bytes.length,
      get(r, c) {
        return bestModules[r * base.size + c] === 1;
      },
    };
  }

  /**
   * Render QR code cleanly onto an HTML5 Canvas with crisp module boundaries.
   */
  function renderToCanvas(qr, canvas, options) {
    const opts = options || {};
    const quiet = opts.quietZone != null ? opts.quietZone : 4;
    const fg = opts.fg || '#0A0C0E';
    const bg = opts.bg || '#FFFFFF';
    const targetPx = opts.pixelSize || 360;
    const totalModules = qr.size + quiet * 2;
    const modulePx = Math.max(2, Math.floor(targetPx / totalModules));
    const finalPx = totalModules * modulePx;

    canvas.width = finalPx;
    canvas.height = finalPx;

    const ctx = canvas.getContext('2d');
    ctx.imageSmoothingEnabled = false;
    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, finalPx, finalPx);

    ctx.fillStyle = fg;
    for (let r = 0; r < qr.size; r++) {
      for (let c = 0; c < qr.size; c++) {
        if (qr.modules[r * qr.size + c]) {
          ctx.fillRect((c + quiet) * modulePx, (r + quiet) * modulePx, modulePx, modulePx);
        }
      }
    }
    return { width: finalPx, height: finalPx, modulePx };
  }

  /**
   * Generate a compact, razor-sharp standalone SVG string for the QR code.
   */
  function toSVG(qr, options) {
    const opts = options || {};
    const quiet = opts.quietZone != null ? opts.quietZone : 4;
    const fg = opts.fg || '#0A0C0E';
    const bg = opts.bg || '#FFFFFF';
    const total = qr.size + quiet * 2;
    const parts = [];

    for (let r = 0; r < qr.size; r++) {
      let c = 0;
      while (c < qr.size) {
        if (qr.modules[r * qr.size + c]) {
          const start = c;
          while (c < qr.size && qr.modules[r * qr.size + c]) c++;
          const run = c - start;
          parts.push(`M${start + quiet},${r + quiet}h${run}v1h-${run}z`);
        } else {
          c++;
        }
      }
    }

    return [
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" shape-rendering="crispEdges" role="img" aria-label="QR Code Version ${qr.version} EC ${qr.ecLevel}">`,
      `<rect width="${total}" height="${total}" fill="${bg}"/>`,
      `<path d="${parts.join('')}" fill="${fg}"/>`,
      `</svg>`,
    ].join('');
  }

  const QREngine = {
    encode,
    renderToCanvas,
    toSVG,
    byteCapacity,
    MAX_VERSION,
    // Exposed for self-test / verification
    _internal: {
      EC_BLOCKS,
      ALIGNMENT_COORDS,
      rsComputeRemainder,
      rsGeneratorPoly,
      computeFormatBits,
      computeVersionBits,
      gfMul,
    },
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = QREngine;
  } else {
    root.QREngine = QREngine;
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
