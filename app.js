/**
 * Dead Drop QR — Application Controller
 * Protocol DD1: DD1|<id>|<index>/<total>|<sha8>|<chunk>
 * Zero external dependencies · Pure client-side optical transceiver
 */
(function () {
  'use strict';

  const MAX_PAYLOAD_BYTES = 65536; // 64 KB hard safety limit
  const PROTOCOL_PREFIX = 'DD1';

  const SAMPLE_ENV = `# Production Air-Gapped Transfer Sample
DATABASE_URL=postgres://deploy:9fK2mP8xQ4vR@db.internal:5432/prod
STRIPE_WEBHOOK_SECRET=whsec_7f8a92c4e1b0d53a6f4c291e8b3a0d72
JWT_SIGNING_KEY=ed25519_0x4B9A2F7E88C1D03E55A9C441B2E7F108
OPERATOR_NOTE="Verified over optical Dead Drop QR stream."`;

  // ---------- Protocol Helpers ----------
  function parseDD1Frame(raw) {
    const text = String(raw || '').trim();
    if (!text.startsWith(PROTOCOL_PREFIX + '|')) return null;
    const p1 = text.indexOf('|');
    const p2 = text.indexOf('|', p1 + 1);
    const p3 = text.indexOf('|', p2 + 1);
    const p4 = text.indexOf('|', p3 + 1);
    if (p2 < 0 || p3 < 0 || p4 < 0) return null;

    const id = text.slice(p1 + 1, p2);
    const seqPart = text.slice(p2 + 1, p3);
    const sha8 = text.slice(p3 + 1, p4);
    const chunk = text.slice(p4 + 1);
    const match = /^(\d+)\/(\d+)$/.exec(seqPart);
    if (!match || !id || !/^[0-9a-f]{8}$/i.test(sha8)) return null;

    const index = parseInt(match[1], 10);
    const total = parseInt(match[2], 10);
    if (index < 1 || total < 1 || index > total) return null;

    return { id, index, total, sha8: sha8.toLowerCase(), chunk };
  }

  async function buildTransmission(opts) {
    // opts: { kind: 'text'|'file', bytes: Uint8Array, name?: string, mime?: string, encrypt: boolean, passphrase: string, mode: 'auto'|'static'|'stream', rawPlaintext: boolean, chunkSize: number, ecLevel: string }
    const { bytes, kind, name, mime, encrypt, passphrase, mode, rawPlaintext, chunkSize, ecLevel } = opts;
    if (!bytes || bytes.length === 0) return null;
    if (bytes.length > MAX_PAYLOAD_BYTES) {
      throw new Error(`Payload (${formatBytes(bytes.length)}) exceeds 64 KB limit.`);
    }

    // Special path: Raw Plaintext QR for stock phone camera scanning
    if (rawPlaintext && !encrypt && kind === 'text' && mode !== 'stream') {
      const rawText = DeadDropCrypto.bytesToUtf8(bytes);
      const qr = QREngine.encode(rawText, { ecLevel });
      const shaFull = await DeadDropCrypto.sha256Hex(bytes);
      return {
        isRaw: true,
        encrypted: false,
        id: 'RAW',
        shaFull,
        sha8: shaFull.slice(0, 8),
        frames: [rawText],
        qrFrames: [qr],
        totalBytes: bytes.length,
      };
    }

    let payloadBytes = bytes;
    if (encrypt) {
      payloadBytes = await DeadDropCrypto.encryptBytes(bytes, passphrase);
    }

    const meta = { k: kind, enc: encrypt ? 1 : 0 };
    if (kind === 'file') {
      meta.n = name || 'payload.bin';
      meta.m = mime || 'application/octet-stream';
    }
    const metaB64 = DeadDropCrypto.bytesToBase64Url(DeadDropCrypto.utf8ToBytes(JSON.stringify(meta)));
    const dataB64 = DeadDropCrypto.bytesToBase64Url(payloadBytes);
    const envelope = `P|${metaB64}|${dataB64}`;

    const shaFull = await DeadDropCrypto.sha256Hex(envelope);
    const sha8 = shaFull.slice(0, 8);
    const id = DeadDropCrypto.generateTransferId();

    const maxSingleCap = QREngine.byteCapacity(QREngine.MAX_VERSION, ecLevel) - 32;
    let effectiveChunk = chunkSize;
    if (mode === 'static') {
      if (envelope.length > maxSingleCap) {
        throw new Error(
          `Payload (${envelope.length} encoded chars) is too large for a single Static QR at EC ${ecLevel} (max ~${maxSingleCap}). Switch to Auto or Stream.`
        );
      }
      effectiveChunk = envelope.length;
    } else if (mode === 'auto' && envelope.length <= chunkSize) {
      effectiveChunk = envelope.length;
    }

    const total = Math.max(1, Math.ceil(envelope.length / effectiveChunk));
    const frames = [];
    for (let i = 0; i < total; i++) {
      const slice = envelope.slice(i * effectiveChunk, (i + 1) * effectiveChunk);
      frames.push(`${PROTOCOL_PREFIX}|${id}|${i + 1}/${total}|${sha8}|${slice}`);
    }

    // Validate capacity of first frame (and encode lazily/cached per frame for smooth UX)
    const firstQr = QREngine.encode(frames[0], { ecLevel });
    const qrCache = new Array(total);
    qrCache[0] = firstQr;

    return {
      isRaw: false,
      encrypted: encrypt,
      id,
      shaFull,
      sha8,
      frames,
      qrFrames: qrCache,
      ecLevel,
      totalBytes: bytes.length,
    };
  }

  function decodeEnvelope(envelopeStr) {
    if (!envelopeStr.startsWith('P|')) {
      throw new Error('Malformed DD1 payload envelope.');
    }
    const sep = envelopeStr.indexOf('|', 2);
    if (sep < 0) throw new Error('Malformed DD1 metadata header.');
    const metaB64 = envelopeStr.slice(2, sep);
    const dataB64 = envelopeStr.slice(sep + 1);
    const metaJson = DeadDropCrypto.bytesToUtf8(DeadDropCrypto.base64UrlToBytes(metaB64));
    const meta = JSON.parse(metaJson);
    const dataBytes = DeadDropCrypto.base64UrlToBytes(dataB64);
    return { meta, dataBytes };
  }

  function formatBytes(n) {
    if (n < 1024) return `${n} B`;
    return `${(n / 1024).toFixed(1)} KB`;
  }

  // ---------- DOM References ----------
  const $ = (id) => document.getElementById(id);

  const els = {
    tabSend: $('tabSend'),
    tabReceive: $('tabReceive'),
    panelSend: $('panelSend'),
    panelReceive: $('panelReceive'),
    cryptoStatusPill: $('cryptoStatusPill'),

    // Send
    dropZone: $('dropZone'),
    sendText: $('sendText'),
    fileInput: $('fileInput'),
    fileAttachment: $('fileAttachment'),
    fileChipName: $('fileChipName'),
    fileChipMeta: $('fileChipMeta'),
    btnRemoveFile: $('btnRemoveFile'),
    payloadSizeReadout: $('payloadSizeReadout'),
    btnLoadSample: $('btnLoadSample'),
    btnEmptySample: $('btnEmptySample'),
    btnClearSend: $('btnClearSend'),

    chkEncrypt: $('chkEncrypt'),
    encryptControls: $('encryptControls'),
    sendPassphrase: $('sendPassphrase'),
    btnToggleSendPass: $('btnToggleSendPass'),
    btnGenPass: $('btnGenPass'),

    modeSegmented: $('modeSegmented'),
    ecSegmented: $('ecSegmented'),
    rngFps: $('rngFps'),
    lblFps: $('lblFps'),
    rngChunk: $('rngChunk'),
    lblChunk: $('lblChunk'),
    chkRawQr: $('chkRawQr'),
    rawQrWrap: $('rawQrWrap'),

    stageModeBadge: $('stageModeBadge'),
    stageEncBadge: $('stageEncBadge'),
    stageFrameCounter: $('stageFrameCounter'),
    qrCanvas: $('qrCanvas'),
    qrEmptyState: $('qrEmptyState'),
    transportBar: $('transportBar'),
    btnPrevFrame: $('btnPrevFrame'),
    btnPlayPause: $('btnPlayPause'),
    btnNextFrame: $('btnNextFrame'),
    frameScrubber: $('frameScrubber'),
    teleVersion: $('teleVersion'),
    teleId: $('teleId'),
    teleLoop: $('teleLoop'),
    teleSha: $('teleSha'),
    btnDownloadSvg: $('btnDownloadSvg'),
    btnDownloadPng: $('btnDownloadPng'),
    btnCopyFrames: $('btnCopyFrames'),
    btnSendToLoopback: $('btnSendToLoopback'),
    sendErrorBanner: $('sendErrorBanner'),

    // Receive
    scannerCapBadge: $('scannerCapBadge'),
    cameraVideo: $('cameraVideo'),
    cameraPlaceholder: $('cameraPlaceholder'),
    scanLaser: $('scanLaser'),
    btnStartCamera: $('btnStartCamera'),
    btnStopCamera: $('btnStopCamera'),
    btnFlipCamera: $('btnFlipCamera'),
    btnLoopbackTest: $('btnLoopbackTest'),
    cameraNote: $('cameraNote'),
    manualFrameInput: $('manualFrameInput'),
    btnIngestFrames: $('btnIngestFrames'),
    btnResetReceive: $('btnResetReceive'),
    ingestFeedback: $('ingestFeedback'),

    rxTransferMeta: $('rxTransferMeta'),
    rxProgressFill: $('rxProgressFill'),
    chunkMatrix: $('chunkMatrix'),
    rxVerifyBadge: $('rxVerifyBadge'),
    rxVerifyIcon: $('rxVerifyIcon'),
    rxVerifyTitle: $('rxVerifyTitle'),
    rxVerifyHash: $('rxVerifyHash'),

    rxDecryptCard: $('rxDecryptCard'),
    rxPassphrase: $('rxPassphrase'),
    btnToggleRxPass: $('btnToggleRxPass'),
    btnDecryptRx: $('btnDecryptRx'),
    rxDecryptError: $('rxDecryptError'),

    rxOutputCard: $('rxOutputCard'),
    rxFileBanner: $('rxFileBanner'),
    rxFileName: $('rxFileName'),
    rxFileMeta: $('rxFileMeta'),
    rxTextOutput: $('rxTextOutput'),
    btnCopyRecovered: $('btnCopyRecovered'),
    btnDownloadRecovered: $('btnDownloadRecovered'),

    toast: $('toast'),
  };

  // ---------- Application State ----------
  const state = {
    activeTab: 'send',
    attachedFile: null, // { name, mime, bytes }
    deliveryMode: 'auto',
    ecLevel: 'M',
    fps: 5,
    chunkSize: 180,
    tx: null,
    currentFrameIdx: 0,
    isPlaying: true,
    playTimer: null,
    rebuildTimer: null,
    buildSeq: 0,

    // Receive session
    rx: {
      id: null,
      total: 0,
      sha8: null,
      chunks: new Map(),
      latestIndex: null,
      assembled: null, // { meta, dataBytes, shaFull }
      recovered: null, // { kind, name, mime, bytes, text }
    },
    camera: {
      stream: null,
      detector: null,
      rafId: null,
      facingMode: 'environment',
      lastScanText: '',
      lastScanAt: 0,
    },
    loopbackTimer: null,
  };

  // ---------- Toast Helper ----------
  let toastTimer = null;
  function showToast(msg) {
    els.toast.textContent = msg;
    els.toast.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.add('hidden'), 2600);
  }

  // ---------- Tab Switching ----------
  function setActiveTab(tab) {
    state.activeTab = tab;
    const isSend = tab === 'send';
    els.tabSend.classList.toggle('active', isSend);
    els.tabSend.setAttribute('aria-selected', String(isSend));
    els.tabReceive.classList.toggle('active', !isSend);
    els.tabReceive.setAttribute('aria-selected', String(!isSend));
    els.panelSend.classList.toggle('hidden', !isSend);
    els.panelReceive.classList.toggle('hidden', isSend);

    if (isSend) {
      stopCamera();
      syncPlaybackTimer();
    } else {
      stopPlaybackTimer();
    }
  }

  // ---------- SEND Mode Logic ----------
  function getActiveSendPayload() {
    if (state.attachedFile) {
      return {
        kind: 'file',
        name: state.attachedFile.name,
        mime: state.attachedFile.mime,
        bytes: state.attachedFile.bytes,
      };
    }
    const text = els.sendText.value;
    if (!text) return null;
    return {
      kind: 'text',
      bytes: DeadDropCrypto.utf8ToBytes(text),
    };
  }

  function updatePayloadReadout() {
    const p = getActiveSendPayload();
    const len = p ? p.bytes.length : 0;
    els.payloadSizeReadout.textContent = `${formatBytes(len)} / 64.0 KB`;
    els.payloadSizeReadout.style.color = len > MAX_PAYLOAD_BYTES ? 'var(--danger)' : '';

    // Disable raw QR option when file or encryption is active
    const canRaw = !state.attachedFile && !els.chkEncrypt.checked && state.deliveryMode !== 'stream';
    els.chkRawQr.disabled = !canRaw;
    if (!canRaw && els.chkRawQr.checked) els.chkRawQr.checked = false;
    els.rawQrWrap.style.opacity = canRaw ? '1' : '0.45';
  }

  function scheduleRebuild(immediate) {
    updatePayloadReadout();
    clearTimeout(state.rebuildTimer);
    if (immediate) {
      rebuildTransmission();
    } else {
      state.rebuildTimer = setTimeout(rebuildTransmission, 160);
    }
  }

  async function rebuildTransmission() {
    const seq = ++state.buildSeq;
    els.sendErrorBanner.classList.add('hidden');

    const payload = getActiveSendPayload();
    if (!payload) {
      clearStage();
      return;
    }

    const encrypt = els.chkEncrypt.checked;
    const passphrase = els.sendPassphrase.value;
    if (encrypt && !passphrase) {
      clearStage();
      els.sendErrorBanner.textContent = 'Encryption enabled — enter or generate a passphrase to arm the QR stream.';
      els.sendErrorBanner.classList.remove('hidden');
      return;
    }

    try {
      const tx = await buildTransmission({
        ...payload,
        encrypt,
        passphrase,
        mode: state.deliveryMode,
        rawPlaintext: els.chkRawQr.checked,
        chunkSize: state.chunkSize,
        ecLevel: state.ecLevel,
      });
      if (seq !== state.buildSeq) return; // Stale async run
      state.tx = tx;
      state.currentFrameIdx = 0;
      state.isPlaying = tx.frames.length > 1;
      renderCurrentFrame();
      syncPlaybackTimer();
    } catch (err) {
      if (seq !== state.buildSeq) return;
      clearStage();
      els.sendErrorBanner.textContent = err.message || String(err);
      els.sendErrorBanner.classList.remove('hidden');
    }
  }

  function clearStage() {
    stopPlaybackTimer();
    state.tx = null;
    state.currentFrameIdx = 0;
    els.qrEmptyState.classList.remove('hidden');
    els.stageModeBadge.textContent = 'STANDBY';
    els.stageModeBadge.className = 'badge-dim';
    els.stageEncBadge.textContent = 'PLAINTEXT';
    els.stageEncBadge.className = 'badge-dim';
    els.stageFrameCounter.textContent = 'FRAME 00 / 00';
    els.transportBar.classList.add('disabled');
    els.teleVersion.textContent = '—';
    els.teleId.textContent = '—';
    els.teleLoop.textContent = '—';
    els.teleSha.textContent = '—';
    els.btnDownloadSvg.disabled = true;
    els.btnDownloadPng.disabled = true;
    els.btnCopyFrames.disabled = true;
    els.btnSendToLoopback.disabled = true;
  }

  function getOrEncodeFrameQr(tx, index) {
    if (!tx.qrFrames[index]) {
      tx.qrFrames[index] = QREngine.encode(tx.frames[index], { ecLevel: tx.ecLevel || state.ecLevel });
    }
    return tx.qrFrames[index];
  }

  function renderCurrentFrame() {
    const tx = state.tx;
    if (!tx) return;

    const total = tx.frames.length;
    const idx = ((state.currentFrameIdx % total) + total) % total;
    state.currentFrameIdx = idx;

    const qr = getOrEncodeFrameQr(tx, idx);
    QREngine.renderToCanvas(qr, els.qrCanvas, { pixelSize: 360, quietZone: 4 });
    els.qrEmptyState.classList.add('hidden');

    // Badges & Telemetry
    if (tx.isRaw) {
      els.stageModeBadge.textContent = 'STATIC · RAW QR';
      els.stageModeBadge.className = 'badge-mint';
    } else if (total === 1) {
      els.stageModeBadge.textContent = 'STATIC · DD1';
      els.stageModeBadge.className = 'badge-mint';
    } else {
      els.stageModeBadge.textContent = state.isPlaying ? 'STREAMING · LIVE' : 'STREAM · PAUSED';
      els.stageModeBadge.className = state.isPlaying ? 'badge-mint' : 'badge-amber';
    }

    els.stageEncBadge.textContent = tx.encrypted ? 'AES-256-GCM' : 'PLAINTEXT';
    els.stageEncBadge.className = tx.encrypted ? 'badge-amber' : 'badge-dim';

    const pad = String(total).length < 2 ? 2 : String(total).length;
    els.stageFrameCounter.textContent = `FRAME ${String(idx + 1).padStart(pad, '0')} / ${String(total).padStart(pad, '0')}`;

    els.teleVersion.textContent = `V${qr.version} (${qr.size}×${qr.size}) · ${qr.ecLevel}`;
    els.teleId.textContent = tx.id;
    els.teleLoop.textContent = total === 1 ? 'STATIC' : `${(total / state.fps).toFixed(1)}s @ ${state.fps}fps`;
    els.teleSha.textContent = tx.sha8;

    // Transport controls
    const isMulti = total > 1;
    els.transportBar.classList.toggle('disabled', !isMulti);
    els.frameScrubber.max = String(total);
    els.frameScrubber.value = String(idx + 1);
    els.btnPlayPause.textContent = state.isPlaying ? '⏸ PAUSE' : '▶ PLAY';

    // Action buttons
    els.btnDownloadSvg.disabled = false;
    els.btnDownloadPng.disabled = false;
    els.btnCopyFrames.disabled = false;
    els.btnSendToLoopback.disabled = false;
  }

  function stopPlaybackTimer() {
    if (state.playTimer) {
      clearInterval(state.playTimer);
      state.playTimer = null;
    }
  }

  function syncPlaybackTimer() {
    stopPlaybackTimer();
    if (state.activeTab !== 'send' || !state.tx || state.tx.frames.length <= 1 || !state.isPlaying) {
      return;
    }
    const intervalMs = Math.max(80, Math.round(1000 / state.fps));
    state.playTimer = setInterval(() => {
      if (!state.tx || state.tx.frames.length <= 1) return;
      state.currentFrameIdx = (state.currentFrameIdx + 1) % state.tx.frames.length;
      renderCurrentFrame();
    }, intervalMs);
  }

  function attachFile(file) {
    if (!file) return;
    if (file.size > MAX_PAYLOAD_BYTES) {
      showToast(`File too large (${formatBytes(file.size)}). Max is 64 KB.`);
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      state.attachedFile = {
        name: file.name,
        mime: file.type || 'application/octet-stream',
        bytes: new Uint8Array(reader.result),
      };
      els.fileChipName.textContent = file.name;
      els.fileChipMeta.textContent = `${formatBytes(file.size)} · ${state.attachedFile.mime}`;
      els.fileAttachment.classList.remove('hidden');
      els.sendText.classList.add('hidden');
      scheduleRebuild(true);
    };
    reader.readAsArrayBuffer(file);
  }

  function clearAttachedFile() {
    state.attachedFile = null;
    els.fileInput.value = '';
    els.fileAttachment.classList.add('hidden');
    els.sendText.classList.remove('hidden');
    scheduleRebuild(true);
  }

  // ---------- RECEIVE Mode Logic ----------
  function resetReceiveSession() {
    clearTimeout(state.loopbackTimer);
    state.rx = {
      id: null,
      total: 0,
      sha8: null,
      chunks: new Map(),
      latestIndex: null,
      assembled: null,
      recovered: null,
    };
    els.rxTransferMeta.textContent = 'NO ACTIVE STREAM';
    els.rxProgressFill.style.width = '0%';
    els.chunkMatrix.innerHTML =
      '<div class="matrix-empty mono muted">Frames will populate here as they are captured (out-of-order supported).</div>';
    els.rxVerifyBadge.classList.add('hidden');
    els.rxDecryptCard.classList.add('hidden');
    els.rxDecryptError.classList.add('hidden');
    els.rxOutputCard.classList.add('hidden');
    els.rxPassphrase.value = '';
    els.ingestFeedback.textContent = 'Session cleared. Ready for frames.';
  }

  function renderChunkMatrix() {
    const rx = state.rx;
    if (!rx.total) return;
    const count = rx.chunks.size;
    const pct = Math.round((count / rx.total) * 100);
    els.rxProgressFill.style.width = `${pct}%`;
    els.rxTransferMeta.textContent = `ID ${rx.id} · ${count}/${rx.total} FRAMES (${pct}%)`;

    const frag = document.createDocumentFragment();
    for (let i = 1; i <= rx.total; i++) {
      const cell = document.createElement('div');
      cell.className = 'chunk-cell';
      if (rx.chunks.has(i)) cell.classList.add('captured');
      if (i === rx.latestIndex) cell.classList.add('latest');
      cell.textContent = String(i).padStart(2, '0');
      cell.title = rx.chunks.has(i) ? `Frame ${i} captured` : `Frame ${i} missing`;
      frag.appendChild(cell);
    }
    els.chunkMatrix.innerHTML = '';
    els.chunkMatrix.appendChild(frag);
  }

  async function ingestSingleScan(rawText) {
    const trimmed = String(rawText || '').trim();
    if (!trimmed) return { status: 'empty' };

    const parsed = parseDD1Frame(trimmed);
    if (!parsed) {
      // Handle raw non-DD1 QR payload gracefully
      const bytes = DeadDropCrypto.utf8ToBytes(trimmed);
      const shaFull = await DeadDropCrypto.sha256Hex(bytes);
      state.rx.id = 'RAW';
      state.rx.total = 1;
      state.rx.chunks = new Map([[1, trimmed]]);
      state.rx.latestIndex = 1;
      renderChunkMatrix();
      showVerifyBadge(true, 'RAW QR CAPTURED (NON-DD1)', `SHA-256: ${shaFull.slice(0, 24)}…`);
      els.rxDecryptCard.classList.add('hidden');
      presentRecovered({ kind: 'text', bytes, text: trimmed });
      return { status: 'raw' };
    }

    // Start new session if ID changed
    if (state.rx.id !== parsed.id || state.rx.total !== parsed.total) {
      resetReceiveSession();
      state.rx.id = parsed.id;
      state.rx.total = parsed.total;
      state.rx.sha8 = parsed.sha8;
    }

    const isNew = !state.rx.chunks.has(parsed.index);
    state.rx.chunks.set(parsed.index, parsed.chunk);
    state.rx.latestIndex = parsed.index;
    renderChunkMatrix();

    if (state.rx.chunks.size === state.rx.total && !state.rx.assembled) {
      await finalizeReassembly();
      return { status: 'complete' };
    }
    return { status: isNew ? 'captured' : 'duplicate', index: parsed.index, total: parsed.total };
  }

  function showVerifyBadge(ok, title, sub) {
    els.rxVerifyBadge.classList.remove('hidden');
    els.rxVerifyBadge.classList.toggle('failed', !ok);
    els.rxVerifyIcon.textContent = ok ? '✓' : '!';
    els.rxVerifyTitle.textContent = title;
    els.rxVerifyHash.textContent = sub;
  }

  async function finalizeReassembly() {
    const rx = state.rx;
    let assembledStr = '';
    for (let i = 1; i <= rx.total; i++) {
      assembledStr += rx.chunks.get(i) || '';
    }

    const computedFull = await DeadDropCrypto.sha256Hex(assembledStr);
    const computed8 = computedFull.slice(0, 8);
    if (computed8 !== rx.sha8) {
      showVerifyBadge(
        false,
        'SHA-256 INTEGRITY MISMATCH',
        `Expected ${rx.sha8}, computed ${computed8}. Re-scan frames.`
      );
      return;
    }

    let decoded;
    try {
      decoded = decodeEnvelope(assembledStr);
    } catch (err) {
      showVerifyBadge(false, 'ENVELOPE DECODE ERROR', err.message);
      return;
    }

    rx.assembled = { ...decoded, shaFull: computedFull };
    showVerifyBadge(
      true,
      decoded.meta.enc ? 'SHA-256 VERIFIED · ENCRYPTED PAYLOAD' : 'SHA-256 VERIFIED · INTEGRITY OK',
      `sha256:${computedFull}`
    );

    if (decoded.meta.enc) {
      els.rxDecryptCard.classList.remove('hidden');
      els.rxOutputCard.classList.add('hidden');
      els.rxDecryptError.classList.add('hidden');
      els.rxPassphrase.focus();
      showToast('Stream reassembled! Enter passphrase to decrypt.');
    } else {
      els.rxDecryptCard.classList.add('hidden');
      presentRecovered({
        kind: decoded.meta.k || 'text',
        name: decoded.meta.n,
        mime: decoded.meta.m,
        bytes: decoded.dataBytes,
        text: decoded.meta.k === 'file' ? null : DeadDropCrypto.bytesToUtf8(decoded.dataBytes),
      });
      showToast('All frames captured & SHA-256 verified!');
    }
  }

  async function attemptDecrypt() {
    if (!state.rx.assembled) return;
    els.rxDecryptError.classList.add('hidden');
    const pass = els.rxPassphrase.value;
    try {
      const plainBytes = await DeadDropCrypto.decryptBytes(state.rx.assembled.dataBytes, pass);
      const meta = state.rx.assembled.meta;
      els.rxDecryptCard.classList.add('hidden');
      presentRecovered({
        kind: meta.k || 'text',
        name: meta.n,
        mime: meta.m,
        bytes: plainBytes,
        text: meta.k === 'file' ? null : DeadDropCrypto.bytesToUtf8(plainBytes),
      });
      showToast('AES-256-GCM decryption verified!');
    } catch (err) {
      els.rxDecryptError.textContent = err.message;
      els.rxDecryptError.classList.remove('hidden');
    }
  }

  function presentRecovered(rec) {
    state.rx.recovered = rec;
    els.rxOutputCard.classList.remove('hidden');

    if (rec.kind === 'file') {
      els.rxFileBanner.classList.remove('hidden');
      els.rxFileName.textContent = rec.name || 'recovered-file.bin';
      els.rxFileMeta.textContent = `${formatBytes(rec.bytes.length)} · ${rec.mime || 'application/octet-stream'}`;
      // Preview if UTF-8 text-like
      const isTextLike = /^(text\/|application\/(json|xml|javascript|x-sh|x-pem))/.test(rec.mime || '') ||
        /\.(txt|env|json|yaml|yml|md|pem|pub|key|cfg|conf|ini|sh|js|ts|py|csv)$/i.test(rec.name || '');
      if (isTextLike && rec.bytes.length <= 32768) {
        els.rxTextOutput.textContent = DeadDropCrypto.bytesToUtf8(rec.bytes);
        els.rxTextOutput.classList.remove('hidden');
        els.btnCopyRecovered.disabled = false;
      } else {
        els.rxTextOutput.textContent = `[Binary file ready — ${formatBytes(rec.bytes.length)}. Click "Download File" to save.]`;
        els.rxTextOutput.classList.remove('hidden');
        els.btnCopyRecovered.disabled = true;
      }
    } else {
      els.rxFileBanner.classList.add('hidden');
      els.rxTextOutput.textContent = rec.text;
      els.rxTextOutput.classList.remove('hidden');
      els.btnCopyRecovered.disabled = false;
    }
  }

  // ---------- Camera BarcodeDetector Scanner ----------
  async function initScannerCapabilities() {
    if ('BarcodeDetector' in window) {
      try {
        const formats = await window.BarcodeDetector.getSupportedFormats();
        if (formats.includes('qr_code')) {
          els.scannerCapBadge.textContent = '● BARCODEDETECTOR NATIVE';
          els.scannerCapBadge.className = 'pill pill-mint';
          els.cameraNote.textContent = 'Native hardware-accelerated BarcodeDetector API detected.';
          return;
        }
      } catch (_e) {
        // Fallback below
      }
    }
    els.scannerCapBadge.textContent = 'FALLBACK MODE';
    els.scannerCapBadge.className = 'pill pill-amber';
    els.btnStartCamera.disabled = true;
    els.cameraNote.textContent =
      'Native BarcodeDetector API is unavailable in this browser (supported in Chromium/Edge/Android/macOS Safari 17+). Use Manual Frame Collector or Loopback Test below.';
  }

  async function startCamera() {
    if (!('BarcodeDetector' in window)) {
      showToast('Native BarcodeDetector not supported in this browser.');
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: {
          facingMode: { ideal: state.camera.facingMode },
          width: { ideal: 1280 },
          height: { ideal: 720 },
        },
        audio: false,
      });
      state.camera.stream = stream;
      state.camera.detector = new window.BarcodeDetector({ formats: ['qr_code'] });
      els.cameraVideo.srcObject = stream;
      await els.cameraVideo.play();
      els.cameraVideo.classList.add('active');
      els.cameraPlaceholder.classList.add('hidden');
      els.scanLaser.classList.remove('hidden');
      els.btnStartCamera.disabled = true;
      els.btnStopCamera.disabled = false;
      els.btnFlipCamera.disabled = false;
      els.ingestFeedback.textContent = 'Camera live — hold QR stream inside reticle.';
      scanCameraLoop();
    } catch (err) {
      els.cameraNote.textContent = `Camera access denied or unavailable: ${err.message}`;
      showToast('Could not access camera.');
    }
  }

  function stopCamera() {
    if (state.camera.rafId) {
      cancelAnimationFrame(state.camera.rafId);
      state.camera.rafId = null;
    }
    if (state.camera.stream) {
      state.camera.stream.getTracks().forEach((t) => t.stop());
      state.camera.stream = null;
    }
    els.cameraVideo.srcObject = null;
    els.cameraVideo.classList.remove('active');
    els.cameraPlaceholder.classList.remove('hidden');
    els.scanLaser.classList.add('hidden');
    if ('BarcodeDetector' in window) els.btnStartCamera.disabled = false;
    els.btnStopCamera.disabled = true;
    els.btnFlipCamera.disabled = true;
  }

  async function scanCameraLoop() {
    if (!state.camera.stream || !state.camera.detector) return;
    try {
      if (els.cameraVideo.readyState >= 2) {
        const codes = await state.camera.detector.detect(els.cameraVideo);
        const now = Date.now();
        for (const code of codes) {
          const val = code.rawValue;
          if (!val) continue;
          if (val === state.camera.lastScanText && now - state.camera.lastScanAt < 350) continue;
          state.camera.lastScanText = val;
          state.camera.lastScanAt = now;
          const res = await ingestSingleScan(val);
          if (res.status === 'captured') {
            els.ingestFeedback.textContent = `Captured frame ${res.index}/${res.total}`;
          } else if (res.status === 'complete') {
            els.ingestFeedback.textContent = 'Stream complete! Stopped scanner.';
            stopCamera();
            return;
          }
        }
      }
    } catch (_err) {
      // Ignore transient frame decode errors
    }
    state.camera.rafId = requestAnimationFrame(scanCameraLoop);
  }

  // ---------- Loopback Protocol Simulator ----------
  async function runLoopbackSimulation() {
    setActiveTab('receive');
    resetReceiveSession();

    let frames = [];
    let simulatedPass = '';

    if (state.tx && state.tx.frames.length > 0) {
      frames = [...state.tx.frames];
      simulatedPass = state.tx.encrypted ? els.sendPassphrase.value : '';
    } else {
      // Build a realistic multi-frame demo transmission on the fly
      const demoTx = await buildTransmission({
        kind: 'text',
        bytes: DeadDropCrypto.utf8ToBytes(SAMPLE_ENV),
        encrypt: false,
        passphrase: '',
        mode: 'stream',
        rawPlaintext: false,
        chunkSize: 110,
        ecLevel: 'M',
      });
      frames = demoTx.frames;
    }

    // Shuffle frame order to prove out-of-order reassembly works!
    const shuffled = frames.map((f, idx) => ({ f, idx }));
    for (let i = shuffled.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      const tmp = shuffled[i];
      shuffled[i] = shuffled[j];
      shuffled[j] = tmp;
    }

    els.ingestFeedback.textContent = `Simulating ${shuffled.length} out-of-order optical frames...`;
    let cursor = 0;

    async function feedNext() {
      if (cursor >= shuffled.length) {
        if (simulatedPass) {
          els.rxPassphrase.value = simulatedPass;
          els.ingestFeedback.textContent = 'Loopback complete — passphrase prefilled, click Decrypt (or test a wrong key!).';
        } else {
          els.ingestFeedback.textContent = `Loopback verified (${shuffled.length}/${shuffled.length} frames reassembled out-of-order).`;
        }
        return;
      }
      const item = shuffled[cursor++];
      await ingestSingleScan(item.f);
      els.ingestFeedback.textContent = `Loopback ingesting frame ${item.idx + 1}/${shuffled.length} (${cursor}/${shuffled.length})...`;
      state.loopbackTimer = setTimeout(feedNext, Math.min(240, Math.max(90, Math.floor(1400 / shuffled.length))));
    }
    feedNext();
  }

  // ---------- Event Wiring ----------
  els.tabSend.addEventListener('click', () => setActiveTab('send'));
  els.tabReceive.addEventListener('click', () => setActiveTab('receive'));

  els.sendText.addEventListener('input', () => scheduleRebuild(false));

  function loadSampleEnv() {
    clearAttachedFile();
    els.sendText.value = SAMPLE_ENV;
    scheduleRebuild(true);
    showToast('Loaded sample .env payload');
  }
  els.btnLoadSample.addEventListener('click', loadSampleEnv);
  els.btnEmptySample.addEventListener('click', loadSampleEnv);

  els.btnClearSend.addEventListener('click', () => {
    clearAttachedFile();
    els.sendText.value = '';
    scheduleRebuild(true);
  });

  // File input & Drag-and-drop
  els.fileInput.addEventListener('change', (e) => {
    if (e.target.files && e.target.files[0]) attachFile(e.target.files[0]);
  });
  els.btnRemoveFile.addEventListener('click', clearAttachedFile);

  ['dragenter', 'dragover'].forEach((evt) => {
    els.dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      els.dropZone.classList.add('drag-over');
    });
  });
  ['dragleave', 'drop'].forEach((evt) => {
    els.dropZone.addEventListener(evt, (e) => {
      e.preventDefault();
      els.dropZone.classList.remove('drag-over');
    });
  });
  els.dropZone.addEventListener('drop', (e) => {
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      attachFile(e.dataTransfer.files[0]);
    }
  });

  // Encryption controls
  els.chkEncrypt.addEventListener('change', () => {
    const on = els.chkEncrypt.checked;
    els.encryptControls.classList.toggle('disabled', !on);
    els.sendPassphrase.disabled = !on;
    els.btnToggleSendPass.disabled = !on;
    els.btnGenPass.disabled = !on;
    if (on && !els.sendPassphrase.value) {
      els.sendPassphrase.focus();
    }
    scheduleRebuild(true);
  });

  els.sendPassphrase.addEventListener('input', () => scheduleRebuild(false));

  els.btnToggleSendPass.addEventListener('click', () => {
    const hidden = els.sendPassphrase.type === 'password';
    els.sendPassphrase.type = hidden ? 'text' : 'password';
    els.btnToggleSendPass.textContent = hidden ? 'Hide' : 'Show';
  });

  els.btnGenPass.addEventListener('click', () => {
    els.sendPassphrase.value = DeadDropCrypto.generatePassphrase();
    els.sendPassphrase.type = 'text';
    els.btnToggleSendPass.textContent = 'Hide';
    scheduleRebuild(true);
    showToast('Generated strong passphrase');
  });

  // Mode / EC / Sliders
  els.modeSegmented.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-mode]');
    if (!btn) return;
    state.deliveryMode = btn.dataset.mode;
    els.modeSegmented.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
    scheduleRebuild(true);
  });

  els.ecSegmented.addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-ec]');
    if (!btn) return;
    state.ecLevel = btn.dataset.ec;
    els.ecSegmented.querySelectorAll('.seg-btn').forEach((b) => b.classList.toggle('active', b === btn));
    scheduleRebuild(true);
  });

  els.rngFps.addEventListener('input', () => {
    state.fps = parseInt(els.rngFps.value, 10);
    els.lblFps.textContent = `${state.fps} FPS`;
    if (state.tx) {
      renderCurrentFrame();
      syncPlaybackTimer();
    }
  });

  els.rngChunk.addEventListener('input', () => {
    state.chunkSize = parseInt(els.rngChunk.value, 10);
    els.lblChunk.textContent = `${state.chunkSize} chars`;
    scheduleRebuild(false);
  });

  els.chkRawQr.addEventListener('change', () => scheduleRebuild(true));

  // Playback transport
  els.btnPlayPause.addEventListener('click', () => {
    if (!state.tx || state.tx.frames.length <= 1) return;
    state.isPlaying = !state.isPlaying;
    renderCurrentFrame();
    syncPlaybackTimer();
  });

  els.btnPrevFrame.addEventListener('click', () => {
    if (!state.tx) return;
    state.isPlaying = false;
    state.currentFrameIdx -= 1;
    renderCurrentFrame();
    syncPlaybackTimer();
  });

  els.btnNextFrame.addEventListener('click', () => {
    if (!state.tx) return;
    state.isPlaying = false;
    state.currentFrameIdx += 1;
    renderCurrentFrame();
    syncPlaybackTimer();
  });

  els.frameScrubber.addEventListener('input', () => {
    if (!state.tx) return;
    state.isPlaying = false;
    state.currentFrameIdx = parseInt(els.frameScrubber.value, 10) - 1;
    renderCurrentFrame();
    syncPlaybackTimer();
  });

  // Exports
  els.btnDownloadSvg.addEventListener('click', () => {
    if (!state.tx) return;
    const qr = getOrEncodeFrameQr(state.tx, state.currentFrameIdx);
    const svg = QREngine.toSVG(qr, { quietZone: 4 });
    const blob = new Blob([svg], { type: 'image/svg+xml;charset=utf-8' });
    triggerDownload(blob, `deaddrop-${state.tx.id}-f${state.currentFrameIdx + 1}.svg`);
    showToast('Downloaded crisp QR SVG');
  });

  els.btnDownloadPng.addEventListener('click', () => {
    if (!state.tx) return;
    els.qrCanvas.toBlob((blob) => {
      if (!blob) return;
      triggerDownload(blob, `deaddrop-${state.tx.id}-f${state.currentFrameIdx + 1}.png`);
      showToast('Downloaded QR PNG');
    }, 'image/png');
  });

  els.btnCopyFrames.addEventListener('click', async () => {
    if (!state.tx) return;
    const payload = state.tx.frames.join('\n');
    try {
      await navigator.clipboard.writeText(payload);
      showToast(`Copied ${state.tx.frames.length} packet frame(s) to clipboard`);
    } catch (_e) {
      showToast('Clipboard blocked — copy manually from Receive paste box.');
    }
  });

  els.btnSendToLoopback.addEventListener('click', runLoopbackSimulation);

  // Receive actions
  els.btnStartCamera.addEventListener('click', startCamera);
  els.btnStopCamera.addEventListener('click', stopCamera);
  els.btnFlipCamera.addEventListener('click', () => {
    state.camera.facingMode = state.camera.facingMode === 'environment' ? 'user' : 'environment';
    stopCamera();
    startCamera();
  });
  els.btnLoopbackTest.addEventListener('click', runLoopbackSimulation);
  els.btnResetReceive.addEventListener('click', resetReceiveSession);

  els.btnIngestFrames.addEventListener('click', async () => {
    const raw = els.manualFrameInput.value.trim();
    if (!raw) return;
    const lines = raw.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    let captured = 0;
    for (const line of lines) {
      const res = await ingestSingleScan(line);
      if (res.status === 'captured' || res.status === 'complete' || res.status === 'raw') {
        captured++;
      }
    }
    els.manualFrameInput.value = '';
    els.ingestFeedback.textContent = `Processed ${lines.length} line(s) · ${captured} new frame(s) accepted.`;
  });

  els.btnToggleRxPass.addEventListener('click', () => {
    const hidden = els.rxPassphrase.type === 'password';
    els.rxPassphrase.type = hidden ? 'text' : 'password';
    els.btnToggleRxPass.textContent = hidden ? 'Hide' : 'Show';
  });

  els.btnDecryptRx.addEventListener('click', attemptDecrypt);
  els.rxPassphrase.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') attemptDecrypt();
  });

  els.btnCopyRecovered.addEventListener('click', async () => {
    if (!state.rx.recovered) return;
    const txt = state.rx.recovered.text != null
      ? state.rx.recovered.text
      : DeadDropCrypto.bytesToUtf8(state.rx.recovered.bytes);
    try {
      await navigator.clipboard.writeText(txt);
      showToast('Recovered payload copied to clipboard!');
    } catch (_e) {
      showToast('Clipboard write unavailable in this context.');
    }
  });

  els.btnDownloadRecovered.addEventListener('click', () => {
    const rec = state.rx.recovered;
    if (!rec) return;
    const filename = rec.name || `deaddrop-recovered-${state.rx.id || 'payload'}.txt`;
    const blob = new Blob([rec.bytes], { type: rec.mime || 'text/plain;charset=utf-8' });
    triggerDownload(blob, filename);
    showToast(`Saved ${filename}`);
  });

  function triggerDownload(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  // ---------- Boot ----------
  (function init() {
    const hasSubtle = typeof crypto !== 'undefined' && Boolean(crypto.subtle);
    if (!hasSubtle) {
      els.cryptoStatusPill.textContent = '! CRYPTO NEEDS HTTPS/LOCALHOST';
      els.cryptoStatusPill.className = 'pill pill-amber';
    }
    initScannerCapabilities();
    updatePayloadReadout();
    clearStage();
  })();
})();
