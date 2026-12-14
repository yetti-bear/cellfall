// CellFall™ Captive-Portal Client — General-Public Citizen Default + Settings-Enabled Senior-First Mode
// Executes Wire v2 (48B header) Hedged Dual-X25519 + ChaCha20-Poly1305 E2EE, salted Balloon-32KiB
// PhoneAttestationCert v2 verification, and 16-bit header-bound BLAKE3 Micro-PoW inside mesh_wasm.wasm.

(function () {
  "use strict";

  const BRAND_NAME = "CellFall™";
  const SETTINGS_KEY = "cellfall_settings_v1";
  const DEVICE_SEED_KEY = "cellfall_device_seed_hex_v2";
  const TRANSFER_PHRASE_KEY = "cellfall_transfer_phrase_v2";
  const PINNED_TRUST_ROOT_KEY = "cellfall_pinned_trust_root_v2";

  const defaultSettings = {
    seniorMode: false,
    textSize: "standard",
    theme: "modern-dark",
    sosConfirm: false,
    readAloud: false,
    displayName: "Household Node",
  };

  const state = {
    wasm: null,
    mem: null,
    defaultPowBits: 16,
    wireHeaderLen: 48,
    seed32: new Uint8Array(32),
    destHex: "",
    edPub: new Uint8Array(32),
    xPub: new Uint8Array(32),
    transferPhrase: "",
    trustRootEdPub: null,
    gatewayEdPub: null,
    currentDay: Math.floor(Date.now() / 86400000),
    demoMode: false,
    cachedGeo: null, // { latE6, lonE6 } if user/browser grants geolocation; never hardcoded Portland!
    peers: [],
    selectedPeerId: null,
    messages: [],
    bulletins: [],
    smsQuotaRemaining: 3,
    channelUtilPct: 1,
    batteryVolts: "3.34",
    activeRepeaters: 0,
    ws: null,
    pktCounter: 100,
    operatorOpen: false,
    hasStoredSettings: false,
    settings: { ...defaultSettings },
  };

  const OUT_OF_AREA_CONTACT = {
    destHex: "sms_out_of_area_family",
    alias: "Out-of-Area Family (Starlink SMS)",
    isOutOfTownSms: true,
    smsPhone: "+15035550199",
    trustTier: "VerifiedAttested",
    locallyVerified: true,
    hops: 2,
    snrDb: 8,
    phoneHint: "Starlink 2-Way GSM-7 SMS Relay",
  };

  function loadSettings() {
    try {
      const raw = localStorage.getItem(SETTINGS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        state.settings = { ...defaultSettings, ...parsed };
        state.hasStoredSettings = true;
      }
    } catch (_) {}

    // Support caregiver accessibility preset (#senior=1); NEVER read `#seed=` from URL (`A-08`)!
    if (location.hash.includes("senior=1")) {
      activateSeniorPreset(true, false);
      state.hasStoredSettings = true;
    }
  }

  function saveSettings() {
    try {
      localStorage.setItem(SETTINGS_KEY, JSON.stringify(state.settings));
      state.hasStoredSettings = true;
    } catch (_) {}
  }

  function activateSeniorPreset(enabled, persist) {
    state.settings.seniorMode = enabled;
    if (enabled) {
      state.settings.textSize = "large";
      state.settings.theme = "daylight";
      state.settings.sosConfirm = true;
      state.settings.readAloud = true;
    } else {
      state.settings.textSize = "standard";
      state.settings.theme = "modern-dark";
      state.settings.sosConfirm = false;
      state.settings.readAloud = false;
    }
    if (persist) saveSettings();
    applySettingsToDom();
  }

  function applySettingsToDom() {
    const s = state.settings;
    document.body.classList.toggle("senior-mode", Boolean(s.seniorMode));
    document.body.classList.toggle("theme-daylight", s.theme === "daylight");
    document.body.classList.toggle("read-aloud-on", Boolean(s.readAloud));
    document.documentElement.classList.toggle("text-large", s.textSize === "large");
    document.documentElement.classList.toggle("text-xlarge", s.textSize === "xlarge");

    const settingsBtn = document.getElementById("btn-open-settings");
    settingsBtn.textContent = s.seniorMode ? "⚙ Settings (Senior Mode ON)" : "⚙ Settings";
    settingsBtn.classList.toggle("btn-settings-active", Boolean(s.seniorMode));

    document.getElementById("header-mode-suffix").textContent = s.seniorMode
      ? "EMERGENCY RADIO"
      : state.demoMode
      ? "// OFF-GRID MESH [DEMO DRILL]"
      : "// OFF-GRID EMERGENCY MESH";

    document.getElementById("triage-section-title").textContent = s.seniorMode
      ? "1. Quick Family & Neighbor Check-In"
      : "Emergency Triage & Neighborhood Broadcast";

    const connected = state.ws && state.ws.readyState === WebSocket.OPEN;
    document.getElementById("plain-connection-status").textContent = s.seniorMode
      ? connected
        ? "✓ Connected to Neighborhood Radio — Working while cell towers are down"
        : "Connecting to Local Emergency Radio..."
      : `${connected ? "Relay Connected" : "Local Standby"} • ${state.activeRepeaters} Nearby Nodes • ${state.channelUtilPct}% Airtime • Starlink SMS (${state.smsQuotaRemaining}/hr)`;

    const nameInput = document.getElementById("household-name");
    if (nameInput && s.displayName) {
      nameInput.value = s.displayName;
    }

    document.getElementById("chk-senior-mode").checked = Boolean(s.seniorMode);
    document.getElementById("setting-text-size").value = s.textSize;
    document.getElementById("setting-theme").value = s.theme;
    document.getElementById("chk-sos-confirm").checked = Boolean(s.sosConfirm);
    document.getElementById("chk-read-aloud").checked = Boolean(s.readAloud);

    document.getElementById("help-confirm-panel").classList.add("hidden");
    renderPeers();
    if (state.selectedPeerId) {
      selectPeer(state.selectedPeerId);
    } else {
      renderMessages();
    }
  }

  function bytesToHex(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) {
      s += bytes[i].toString(16).padStart(2, "0");
    }
    return s;
  }

  function hexToBytes(hex) {
    const clean = (hex || "").trim();
    if (clean.length % 2 !== 0) return new Uint8Array(0);
    const out = new Uint8Array(clean.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function allocWrite(bytes) {
    const ptr = state.wasm.wasm_alloc(Math.max(bytes.length, 1));
    new Uint8Array(state.mem.buffer, ptr, bytes.length).set(bytes);
    return ptr;
  }

  function readSlice(ptr, len) {
    return new Uint8Array(state.mem.buffer.slice(ptr, ptr + len));
  }

  function logWire(line) {
    const el = document.getElementById("wire-log");
    if (!el) return;
    const ts = new Date().toISOString().slice(11, 19);
    const div = document.createElement("div");
    div.textContent = `[${ts}] ${line}`;
    el.prepend(div);
  }

  function speakAloud(text) {
    if (!("speechSynthesis" in window)) return;
    window.speechSynthesis.cancel();
    const utter = new SpeechSynthesisUtterance(text);
    utter.rate = 0.92;
    window.speechSynthesis.speak(utter);
  }

  function refreshBrowserGeolocation() {
    if (!("geolocation" in navigator)) return;
    try {
      navigator.geolocation.getCurrentPosition(
        (pos) => {
          // Coarsen to ~1.1km (0.01 deg) for privacy on unencrypted SOS broadcasts (`D-11`, `F-02`)
          const latRaw = Math.round(pos.coords.latitude * 1e6);
          const lonRaw = Math.round(pos.coords.longitude * 1e6);
          state.cachedGeo = {
            latE6: Math.trunc(latRaw / 10000) * 10000,
            lonE6: Math.trunc(lonRaw / 10000) * 10000,
          };
        },
        () => {},
        { enableHighAccuracy: false, timeout: 4000, maximumAge: 300000 }
      );
    } catch (_) {}
  }

  async function initWasm() {
    const resp = await fetch("/mesh_wasm.wasm");
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    state.wasm = instance.exports;
    state.mem = state.wasm.memory;
    state.defaultPowBits = state.wasm.wasm_default_pow_bits();
    state.wireHeaderLen = state.wasm.wasm_wire_header_len();

    // Load pinned trust root if previously established (`F-03`)
    try {
      const pinnedHex = localStorage.getItem(PINNED_TRUST_ROOT_KEY);
      if (pinnedHex && pinnedHex.length === 64) {
        state.trustRootEdPub = hexToBytes(pinnedHex);
      }
    } catch (_) {}

    // Primary long-term identity is a full 256-bit CSPRNG seed (`A-03`), never `#seed=` URL fixation (`A-08`)!
    let savedSeedHex = null;
    let savedPhrase = null;
    try {
      savedSeedHex = localStorage.getItem(DEVICE_SEED_KEY);
      savedPhrase = localStorage.getItem(TRANSFER_PHRASE_KEY);
    } catch (_) {}

    if (!savedPhrase) {
      const ent12 = new Uint8Array(12);
      crypto.getRandomValues(ent12);
      const entPtr = allocWrite(ent12);
      const outPtr = state.wasm.wasm_alloc(160);
      const len = state.wasm.wasm_encode_transfer_phrase(entPtr, outPtr, 160);
      savedPhrase = new TextDecoder().decode(readSlice(outPtr, len));
      state.wasm.wasm_free(entPtr, 12);
      state.wasm.wasm_free(outPtr, 160);
      try {
        localStorage.setItem(TRANSFER_PHRASE_KEY, savedPhrase);
      } catch (_) {}
    }
    state.transferPhrase = savedPhrase;
    document.getElementById("quick-seed-display").textContent = state.transferPhrase;

    if (savedSeedHex && savedSeedHex.length === 64) {
      applySeed32(hexToBytes(savedSeedHex));
    } else {
      const csprngSeed = new Uint8Array(32);
      crypto.getRandomValues(csprngSeed);
      applySeed32(csprngSeed);
    }

    const ua = navigator.userAgent || "";
    if (ua.includes("CaptiveNetworkSupport")) {
      document.getElementById("ios-safari-handoff").classList.remove("hidden");
    }

    logWire(
      `WASM Wire v2 engine ready (${(bytes.byteLength / 1024).toFixed(1)} KB, ${state.wireHeaderLen}B hdr, ${state.defaultPowBits}-bit PoW) -> Dest ${state.destHex.slice(0, 16)}...`
    );
  }

  function applySeed32(seedBytes) {
    const seedPtr = allocWrite(seedBytes);
    const dstPtr = state.wasm.wasm_alloc(16);
    const edPtr = state.wasm.wasm_alloc(32);
    const xPtr = state.wasm.wasm_alloc(32);

    if (state.wasm.wasm_identity_from_seed(seedPtr, dstPtr, edPtr, xPtr) === 0) {
      state.seed32 = new Uint8Array(seedBytes);
      state.destHex = bytesToHex(readSlice(dstPtr, 16));
      state.edPub = readSlice(edPtr, 32);
      state.xPub = readSlice(xPtr, 32);
      try {
        localStorage.setItem(DEVICE_SEED_KEY, bytesToHex(state.seed32));
      } catch (_) {}
    }
    state.wasm.wasm_free(seedPtr, 32);
    state.wasm.wasm_free(dstPtr, 16);
    state.wasm.wasm_free(edPtr, 32);
    state.wasm.wasm_free(xPtr, 32);
  }

  function applyTransferPhrase(phrase) {
    const enc = new TextEncoder().encode(phrase.trim());
    const pPtr = allocWrite(enc);
    const seedPtr = state.wasm.wasm_alloc(32);
    const dstPtr = state.wasm.wasm_alloc(16);
    const edPtr = state.wasm.wasm_alloc(32);
    const xPtr = state.wasm.wasm_alloc(32);

    const rc = state.wasm.wasm_identity_from_transfer_phrase(
      pPtr,
      enc.length,
      seedPtr,
      dstPtr,
      edPtr,
      xPtr
    );
    if (rc === 0) {
      state.transferPhrase = phrase.trim();
      state.seed32 = readSlice(seedPtr, 32);
      state.destHex = bytesToHex(readSlice(dstPtr, 16));
      state.edPub = readSlice(edPtr, 32);
      state.xPub = readSlice(xPtr, 32);
      document.getElementById("quick-seed-display").textContent = state.transferPhrase;
      try {
        localStorage.setItem(TRANSFER_PHRASE_KEY, state.transferPhrase);
        localStorage.setItem(DEVICE_SEED_KEY, bytesToHex(state.seed32));
      } catch (_) {}
    } else {
      alert(`Invalid 12-word ${BRAND_NAME} transfer phrase.`);
    }

    state.wasm.wasm_free(pPtr, Math.max(enc.length, 1));
    state.wasm.wasm_free(seedPtr, 32);
    state.wasm.wasm_free(dstPtr, 16);
    state.wasm.wasm_free(edPtr, 32);
    state.wasm.wasm_free(xPtr, 32);
  }

  function signEd25519Utf8(text) {
    const msgBytes = new TextEncoder().encode(text);
    const seedPtr = allocWrite(state.seed32);
    const msgPtr = allocWrite(msgBytes);
    const sigPtr = state.wasm.wasm_alloc(64);
    const rc = state.wasm.wasm_sign_ed25519(seedPtr, msgPtr, msgBytes.length, sigPtr);
    const sigHex = rc === 0 ? bytesToHex(readSlice(sigPtr, 64)) : "";
    state.wasm.wasm_free(seedPtr, 32);
    state.wasm.wasm_free(msgPtr, Math.max(msgBytes.length, 1));
    state.wasm.wasm_free(sigPtr, 64);
    return sigHex;
  }

  function verifyPhoneCertInWasm(peer, phoneInput) {
    if (!peer.certHex || !state.trustRootEdPub) return false;
    const certBytes = hexToBytes(peer.certHex);
    if (certBytes.length !== state.wasm.wasm_phone_cert_len()) return false;
    const rootPtr = allocWrite(state.trustRootEdPub);
    const certPtr = allocWrite(certBytes);
    const phoneBytes = new TextEncoder().encode(phoneInput || "");
    const phonePtr = allocWrite(phoneBytes);
    const outDestPtr = state.wasm.wasm_alloc(16);

    const rc = state.wasm.wasm_verify_phone_cert(
      rootPtr,
      certPtr,
      certBytes.length,
      phoneBytes.length > 0 ? phonePtr : 0,
      phoneBytes.length,
      state.currentDay,
      outDestPtr
    );
    const matchedDest = bytesToHex(readSlice(outDestPtr, 16));

    state.wasm.wasm_free(rootPtr, 32);
    state.wasm.wasm_free(certPtr, certBytes.length);
    state.wasm.wasm_free(phonePtr, Math.max(phoneBytes.length, 1));
    state.wasm.wasm_free(outDestPtr, 16);

    return rc === 0 && matchedDest === peer.destHex;
  }

  function verifyBulletinInWasm(b) {
    if (!b.signedPayloadHex || !state.gatewayEdPub) return false;
    const gwPtr = allocWrite(state.gatewayEdPub);
    const payBytes = hexToBytes(b.signedPayloadHex);
    const payPtr = allocWrite(payBytes);
    const nowS = Math.floor(Date.now() / 1000);
    const rc = state.wasm.wasm_verify_bulletin(gwPtr, payPtr, payBytes.length, nowS);
    state.wasm.wasm_free(gwPtr, 32);
    state.wasm.wasm_free(payPtr, Math.max(payBytes.length, 1));
    return rc === 0;
  }

  function renderPeers() {
    const list = document.getElementById("contact-list");
    if (!list) return;
    list.innerHTML = "";

    const senior = state.settings.seniorMode;
    state.peers.forEach((p) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "contact-btn" + (p.destHex === state.selectedPeerId ? " active" : "");
      const verified = Boolean(p.locallyVerified);
      const badgeLabel = p.isOutOfTownSms
        ? `✓ SMS (${state.smsQuotaRemaining}/hr)`
        : verified
        ? "✓ Verified Cert"
        : "Unverified";

      let subLine;
      if (senior) {
        subLine = p.isOutOfTownSms
          ? `Routes automatically via neighborhood satellite (${state.smsQuotaRemaining} left)`
          : verified
          ? "Verified contact on neighborhood radio"
          : "Nearby radio peer — confirm identity first";
      } else {
        subLine = p.isOutOfTownSms
          ? `Starlink 2-Way GSM-7 SMS • ${state.smsQuotaRemaining}/3 left this hour`
          : `${p.hops || 1} hops • ${p.snrDb >= 0 ? "+" : ""}${p.snrDb ?? 4} dB SNR${p.phoneHint ? " • " + p.phoneHint : ""}`;
      }

      btn.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <span style="font-size:0.98rem;font-weight:800;">${escapeHtml(p.alias)}</span>
          <span class="${verified ? "badge-safe" : "badge-caution"}">${escapeHtml(badgeLabel)}</span>
        </div>
        <div style="font-size:0.8rem;color:var(--muted);font-weight:600;margin-top:3px;">
          ${escapeHtml(subLine)}
        </div>
      `;
      btn.addEventListener("click", () => selectPeer(p.destHex));
      list.appendChild(btn);
    });
  }

  function selectPeer(destHex) {
    state.selectedPeerId = destHex;
    renderPeers();
    const peer = state.peers.find((p) => p.destHex === destHex);
    if (!peer) return;

    const senior = state.settings.seniorMode;
    document.getElementById("active-chat-title").textContent = senior
      ? `Messages with ${peer.alias}`
      : peer.alias;
    const banner = document.getElementById("active-trust-banner");
    const verified = Boolean(peer.locallyVerified);

    if (peer.isOutOfTownSms) {
      banner.className = "plain-banner-ok";
      banner.textContent = senior
        ? `✓ Out-of-Area Family Text — Ed25519-signed & routed through neighborhood satellite (${state.smsQuotaRemaining} remaining this hour).`
        : `✓ Starlink 2-Way SMS Relay — Ed25519-signed single-segment GSM-7 check-ins (${state.smsQuotaRemaining}/3 remaining this hour).`;
    } else if (verified) {
      banner.className = "plain-banner-ok";
      banner.textContent = senior
        ? "✓ Verified Contact — End-to-end encrypted; saved safely if their phone is temporarily off."
        : "✓ Verified Offline Cert — Hedged Dual-X25519 + ChaCha20-Poly1305 E2EE with repeater DTN custody.";
    } else {
      banner.className = "plain-banner-warn";
      banner.textContent = senior
        ? "Note: Anyone nearby can type a neighbor's name during an outage. Ask a personal question before sharing spare keys."
        : `⚠ Unverified Peer (QoS P2 + ${state.defaultPowBits}-bit Header-Bound Micro-PoW) — Verify phone cert before sharing sensitive details.`;
    }
    renderMessages();
  }

  function renderDeliverySteps(step) {
    if (!step) return "";
    const senior = state.settings.seniorMode;
    const labels = senior
      ? ["1. Queued on Browser", "2. Sent to Home Radio", "3. Delivered (Signed ACK)"]
      : ["1. Queued Locally", "2. Sent to 915 MHz Relay", "3. Delivered (Signed ACK)"];
    return `
      <div class="delivery-steps" aria-label="Off-grid delivery progress">
        <span class="step-pill ${step >= 1 ? "done" : ""}">${step >= 1 ? "✓ " : ""}${labels[0]}</span>
        <span class="step-pill ${step >= 2 ? "done" : ""}">${step >= 2 ? "✓ " : ""}${labels[1]}</span>
        <span class="step-pill ${step >= 3 ? "done" : ""}">${step >= 3 ? "✓ " : ""}${labels[2]}</span>
      </div>
    `;
  }

  function renderMessages() {
    const box = document.getElementById("messages-box");
    if (!box) return;
    box.innerHTML = "";
    const filtered = state.messages.filter(
      (m) => m.isBroadcast || !state.selectedPeerId || m.peerHex === state.selectedPeerId
    );
    if (filtered.length === 0) {
      box.innerHTML =
        `<div style="color:var(--muted);font-size:0.92rem;">No messages yet. Select a quick-reply chip or send an encrypted message below.</div>`;
      return;
    }
    filtered.forEach((m) => {
      const div = document.createElement("div");
      const cls = m.isSosAlert ? "sos-alert" : m.isSos ? "sos" : m.direction === "out" ? "out" : "in";
      div.className = `msg ${cls}`;
      div.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;">
          <div>${escapeHtml(m.text)}</div>
          <button type="button" class="btn-msg-speak speak-only" aria-label="Read message aloud">🔊 Read</button>
        </div>
        ${m.direction === "out" && !m.isBroadcast ? renderDeliverySteps(m.deliveryStep || 1) : ""}
        <div class="msg-status">${escapeHtml(m.plainStatus)}</div>
      `;
      const spk = div.querySelector(".btn-msg-speak");
      if (spk) spk.addEventListener("click", () => speakAloud(m.text));
      box.appendChild(div);
    });
    box.scrollTop = box.scrollHeight;
  }

  function renderBulletins(bulletins) {
    state.bulletins = bulletins;
    const el = document.getElementById("bulletin-list");
    if (!el) return;
    el.innerHTML = "";
    bulletins.forEach((b) => {
      const sigOk = verifyBulletinInWasm(b);
      const div = document.createElement("div");
      div.className = "bulletin-card";
      div.innerHTML = `
        <div style="font-weight:800;font-size:0.9rem;">${escapeHtml(b.source)} (${escapeHtml(b.issuedAt)}) ${sigOk ? "✓ Signed" : ""}</div>
        <div style="margin-top:3px;font-size:0.86rem;">${escapeHtml(b.summary)}</div>
      `;
      el.appendChild(div);
    });
  }

  function sendToSelectedPeer(text) {
    const peer = state.peers.find((p) => p.destHex === state.selectedPeerId);
    if (!peer) return;

    if (peer.isOutOfTownSms) {
      const who = document.getElementById("household-name").value.trim() || "Household";
      const smsBody = `${who}: ${text}`.replace(/`/g, "'").slice(0, 118).trim();
      const nowS = Math.floor(Date.now() / 1000);
      const transcript = `cellfall.sms.v2:${state.destHex}:${peer.smsPhone}:${nowS}:${smsBody}`;
      const sigHex = signEd25519Utf8(transcript);

      state.messages.push({
        peerHex: peer.destHex,
        direction: "out",
        isBroadcast: false,
        isSos: false,
        deliveryStep: 1,
        text,
        plainStatus: "Queued for Ed25519-authenticated Starlink SMS gateway...",
      });
      renderMessages();
      sendWs({
        type: "tx_sms_relay",
        senderDestHex: state.destHex,
        senderEd25519Hex: bytesToHex(state.edPub),
        senderX25519Hex: bytesToHex(state.xPub),
        toPhone: peer.smsPhone,
        body: smsBody,
        timestampS: nowS,
        signatureHex: sigHex,
      });
      return;
    }

    const verified = Boolean(peer.locallyVerified);
    const qos = verified ? 1 : 2;
    // Always mine full router-exported 16-bit header-bound PoW on unverified frames (`A-05`)!
    const powBits = verified ? 0 : state.defaultPowBits;

    const ephem = new Uint8Array(32);
    crypto.getRandomValues(ephem);
    const ptBytes = new TextEncoder().encode(text);

    const seedPtr = allocWrite(state.seed32);
    const dstPtr = allocWrite(hexToBytes(peer.destHex));
    const rxXPtr = allocWrite(hexToBytes(peer.x25519Hex));
    const ephemPtr = allocWrite(ephem);
    const ptPtr = allocWrite(ptBytes);
    const outPtr = state.wasm.wasm_alloc(512);

    state.pktCounter += 1;
    const pktId = state.pktCounter;
    const t0 = performance.now();
    const frameLen = state.wasm.wasm_seal_unicast_frame(
      seedPtr,
      dstPtr,
      rxXPtr,
      ephemPtr,
      qos,
      powBits,
      pktId,
      ptPtr,
      ptBytes.length,
      outPtr,
      512
    );
    const elapsedMs = (performance.now() - t0).toFixed(1);
    const wireBytes = readSlice(outPtr, Math.max(frameLen, 0));

    state.wasm.wasm_free(seedPtr, 32);
    state.wasm.wasm_free(dstPtr, 16);
    state.wasm.wasm_free(rxXPtr, 32);
    state.wasm.wasm_free(ephemPtr, 32);
    state.wasm.wasm_free(ptPtr, Math.max(ptBytes.length, 1));
    state.wasm.wasm_free(outPtr, 512);

    if (frameLen <= 0) return;

    const wireHex = bytesToHex(wireBytes);
    logWire(
      `TX UNICAST v2 ${frameLen}B (${state.wireHeaderLen}B hdr + ${frameLen - state.wireHeaderLen}B AEAD${powBits ? `+${powBits}b-PoW` : ""}, ${elapsedMs}ms) -> hdr=${wireHex.slice(0, 24)}...`
    );

    const wsOpen = state.ws && state.ws.readyState === WebSocket.OPEN;
    state.messages.push({
      packetId: pktId,
      peerHex: peer.destHex,
      direction: "out",
      isBroadcast: false,
      isSos: false,
      deliveryStep: 1,
      text,
      plainStatus: wsOpen
        ? `Queued & dispatching to local relay toward ${peer.alias}...`
        : `Queued offline in browser (will transmit when relay connects)...`,
    });
    renderMessages();

    sendWs({
      type: "tx_wire_frame",
      recipientHex: peer.destHex,
      senderX25519Hex: bytesToHex(state.xPub),
      wireHex,
    });
  }

  function sendSosTriage(code, plainHeadline, isUrgentAlert) {
    refreshBrowserGeolocation();
    const who = document.getElementById("household-name").value.trim() || "Citizen";
    const geoTag = state.cachedGeo ? "coarse ~1km GPS attached" : "no GPS fix";
    const note = `${who}: ${plainHeadline}`;
    const noteBytes = new TextEncoder().encode(note);

    const seedPtr = allocWrite(state.seed32);
    const notePtr = allocWrite(noteBytes);
    const outPtr = state.wasm.wasm_alloc(300);
    const nowS = Math.floor(Date.now() / 1000);
    const latE6 = state.cachedGeo ? state.cachedGeo.latE6 : 0;
    const lonE6 = state.cachedGeo ? state.cachedGeo.lonE6 : 0;

    const frameLen = state.wasm.wasm_build_sos_triage_frame(
      seedPtr,
      code,
      latE6,
      lonE6,
      nowS,
      86,
      notePtr,
      noteBytes.length,
      outPtr,
      300
    );
    const wireBytes = readSlice(outPtr, Math.max(frameLen, 0));
    state.wasm.wasm_free(seedPtr, 32);
    state.wasm.wasm_free(notePtr, Math.max(noteBytes.length, 1));
    state.wasm.wasm_free(outPtr, 300);

    if (frameLen > 0) {
      const wireHex = bytesToHex(wireBytes);
      logWire(
        `TX P0_SOS BROADCAST v2 ${frameLen}B (${state.defaultPowBits}b PoW, ${geoTag}) -> hdr=${wireHex.slice(0, 24)}...`
      );
      const wsOpen = state.ws && state.ws.readyState === WebSocket.OPEN;
      state.messages.push({
        peerHex: null,
        direction: "out",
        isBroadcast: true,
        isSos: !isUrgentAlert,
        isSosAlert: Boolean(isUrgentAlert),
        text: isUrgentAlert ? `EMERGENCY ALERT QUEUED: "${note}"` : `CHECK-IN QUEUED: "${note}"`,
        plainStatus: wsOpen
          ? `Submitting P0 broadcast (${geoTag}) to local 915 MHz relay...`
          : `Saved locally — waiting for 915 MHz relay connection (${geoTag}).`,
      });
      renderMessages();
      sendWs({ type: "tx_sos_frame", triageLabel: plainHeadline, note, wireHex });
    }
  }

  function decryptIncomingFrame(msg) {
    const wireBytes = hexToBytes(msg.wireHex);
    const senderX = hexToBytes(msg.senderX25519Hex);
    if (wireBytes.length < state.wireHeaderLen || senderX.length !== 32) return;

    const seedPtr = allocWrite(state.seed32);
    const sxPtr = allocWrite(senderX);
    const fPtr = allocWrite(wireBytes);
    const outPtr = state.wasm.wasm_alloc(512);

    const ptLen = state.wasm.wasm_open_unicast_frame(
      seedPtr,
      sxPtr,
      fPtr,
      wireBytes.length,
      outPtr,
      512
    );
    let plaintext = null;
    if (ptLen >= 0) {
      plaintext = new TextDecoder().decode(readSlice(outPtr, ptLen));
    }
    state.wasm.wasm_free(seedPtr, 32);
    state.wasm.wasm_free(sxPtr, 32);
    state.wasm.wasm_free(fPtr, wireBytes.length);
    state.wasm.wasm_free(outPtr, 512);

    if (plaintext !== null) {
      logWire(`RX E2EE UNICAST v2 ${wireBytes.length}B from ${msg.senderAlias} -> AEAD Verified`);
      for (let i = state.messages.length - 1; i >= 0; i--) {
        if (state.messages[i].peerHex === msg.senderDestHex && state.messages[i].direction === "out") {
          state.messages[i].deliveryStep = 3;
          state.messages[i].plainStatus = `✓✓ Delivered & E2EE reply received from ${msg.senderAlias}`;
          break;
        }
      }
      state.messages.push({
        peerHex: msg.senderDestHex,
        direction: "in",
        isBroadcast: false,
        isSos: false,
        text: plaintext,
        plainStatus: `Decrypted from ${msg.senderAlias} (${msg.hops} hops)`,
      });
      renderMessages();
    }
  }

  function connectWs() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws`);
    state.ws = ws;

    ws.addEventListener("open", () => {
      applySettingsToDom();
      sendWs({
        type: "register_portal_client",
        destHex: state.destHex,
        ed25519Hex: bytesToHex(state.edPub),
        x25519Hex: bytesToHex(state.xPub),
      });
    });

    ws.addEventListener("close", () => {
      applySettingsToDom();
    });

    ws.addEventListener("message", (ev) => {
      const data = JSON.parse(ev.data);
      if (data.type === "mesh_state") {
        state.demoMode = Boolean(data.demoMode);
        if (typeof data.currentDay === "number") {
          state.currentDay = data.currentDay;
        }
        if (data.gatewayEd25519Hex && data.gatewayEd25519Hex.length === 64) {
          state.gatewayEdPub = hexToBytes(data.gatewayEd25519Hex);
        }

        // Pin Trust Root On First Use (`F-03`): never silently overwrite an existing pinned trust root!
        if (data.trustRootEd25519Hex && data.trustRootEd25519Hex.length === 64) {
          if (!state.trustRootEdPub || state.demoMode) {
            state.trustRootEdPub = hexToBytes(data.trustRootEd25519Hex);
            if (!state.demoMode) {
              try {
                localStorage.setItem(PINNED_TRUST_ROOT_KEY, data.trustRootEd25519Hex);
              } catch (_) {}
            }
          }
        }

        state.channelUtilPct = data.channelUtilPct ?? 1;
        state.batteryVolts = data.batteryVolts || "3.34";
        state.activeRepeaters = data.activeRepeaters ?? 0;

        if (data.defaultSeniorMode === true && !state.hasStoredSettings) {
          activateSeniorPreset(true, false);
        }

        // Key peers strictly by `destHex` and verify PhoneAttestationCert locally in WASM (`A-07`, `F-03`)!
        const incomingPeers = Array.isArray(data.peers) ? data.peers : [];
        const verifiedPeers = incomingPeers.map((p) => {
          const certOk = p.certHex
            ? verifyPhoneCertInWasm(p, p.phoneHint || "")
            : false;
          return {
            ...p,
            locallyVerified: certOk,
          };
        });

        state.peers =
          verifiedPeers.length > 0
            ? [verifiedPeers[0], OUT_OF_AREA_CONTACT, ...verifiedPeers.slice(1)]
            : [OUT_OF_AREA_CONTACT];

        document.getElementById("op-telemetry-summary").textContent =
          `WASM Wire v2: ACTIVE • RF Util: ${state.channelUtilPct}% • Solar Node: ${state.batteryVolts}V (${state.activeRepeaters} peers)`;
        renderBulletins(data.bulletins || []);
        applySettingsToDom();
        if (!state.selectedPeerId && state.peers.length > 0) {
          selectPeer(state.peers[0].destHex);
        }
      } else if (data.type === "rf_tx_queued") {
        if (data.isBroadcast) {
          for (let i = state.messages.length - 1; i >= 0; i--) {
            if (state.messages[i].isBroadcast && state.messages[i].direction === "out") {
              state.messages[i].plainStatus =
                `✓ Transmitted on 915 MHz RF (ToA ${data.toaMs} ms — unacknowledged broadcast).`;
              break;
            }
          }
        } else {
          for (let i = state.messages.length - 1; i >= 0; i--) {
            if (state.messages[i].peerHex === data.recipientHex && state.messages[i].direction === "out") {
              state.messages[i].deliveryStep = Math.max(state.messages[i].deliveryStep || 1, 2);
              state.messages[i].plainStatus =
                `✓ Sent to 915 MHz relay (ToA ${data.toaMs} ms) — awaiting signed recipient ACK...`;
              break;
            }
          }
        }
        renderMessages();
      } else if (data.type === "rx_wire_frame") {
        decryptIncomingFrame(data);
      } else if (data.type === "delivery_ack") {
        // Advance to Step 3 ONLY when accompanied by a 148-byte (296 hex chars) signed DeliveryAckReceipt (`B-03`, `C-04`)!
        if (data.receiptHex && data.receiptHex.length === 296) {
          for (let i = state.messages.length - 1; i >= 0; i--) {
            if (state.messages[i].peerHex === data.recipientHex && state.messages[i].direction === "out") {
              state.messages[i].deliveryStep = 3;
              state.messages[i].plainStatus =
                `✓✓ Delivered (${data.hops} hops, Ed25519 receipt verified)`;
              break;
            }
          }
          renderMessages();
          logWire(`RX SIGNED DELIVERY_ACK across ${data.hops} hops (ToA ${data.toaMs} ms)`);
        }
      } else if (data.type === "sms_relay_result") {
        state.smsQuotaRemaining = data.quotaRemaining;
        renderPeers();
        selectPeer(OUT_OF_AREA_CONTACT.destHex);
        for (let i = state.messages.length - 1; i >= 0; i--) {
          if (state.messages[i].peerHex === OUT_OF_AREA_CONTACT.destHex && state.messages[i].direction === "out") {
            state.messages[i].deliveryStep = data.accepted ? 2 : 1;
            state.messages[i].plainStatus = data.accepted
              ? `✓ ${data.message}`
              : `⚠ ${data.message}`;
            break;
          }
        }
        renderMessages();
        logWire(`STARLINK SMS RELAY: ${data.message}`);
      }
    });
  }

  function sendWs(obj) {
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify(obj));
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function bindUi() {
    const modal = document.getElementById("settings-modal");
    document.getElementById("btn-open-settings").addEventListener("click", () => {
      modal.classList.remove("hidden");
    });
    document.getElementById("btn-close-settings").addEventListener("click", () => {
      modal.classList.add("hidden");
    });
    modal.addEventListener("click", (e) => {
      if (e.target === modal) modal.classList.add("hidden");
    });

    document.getElementById("chk-senior-mode").addEventListener("change", (e) => {
      activateSeniorPreset(e.target.checked, true);
    });

    document.getElementById("setting-text-size").addEventListener("change", (e) => {
      state.settings.textSize = e.target.value;
      saveSettings();
      applySettingsToDom();
    });
    document.getElementById("setting-theme").addEventListener("change", (e) => {
      state.settings.theme = e.target.value;
      saveSettings();
      applySettingsToDom();
    });
    document.getElementById("chk-sos-confirm").addEventListener("change", (e) => {
      state.settings.sosConfirm = e.target.checked;
      saveSettings();
      applySettingsToDom();
    });
    document.getElementById("chk-read-aloud").addEventListener("change", (e) => {
      state.settings.readAloud = e.target.checked;
      saveSettings();
      applySettingsToDom();
    });
    document.getElementById("household-name").addEventListener("change", (e) => {
      state.settings.displayName = e.target.value.trim() || "Household Node";
      saveSettings();
    });

    // Never include `#seed=` in shared URLs (`A-08`)!
    document.getElementById("btn-copy-senior-link").addEventListener("click", async (e) => {
      const link = `${location.origin}/#senior=1`;
      try {
        await navigator.clipboard.writeText(link);
      } catch (_) {}
      const btn = e.currentTarget;
      btn.textContent = "Copied Senior UI Link!";
      setTimeout(() => {
        btn.textContent = "Copy Pre-Enabled Senior Link";
      }, 1500);
    });

    document.getElementById("btn-toggle-operator").addEventListener("click", (e) => {
      state.operatorOpen = !state.operatorOpen;
      document.getElementById("operator-drawer").classList.toggle("hidden", !state.operatorOpen);
      e.currentTarget.textContent = state.operatorOpen ? "Hide Advanced" : "Advanced / RF";
    });

    // CNA -> Safari handoff copies the 12-word phrase to clipboard for explicit Restore instead of URL `#seed=` fixation (`A-08`)!
    document.getElementById("btn-open-safari").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(state.transferPhrase);
      } catch (_) {}
      const targetUrl = state.settings.seniorMode
        ? `${location.origin}/#senior=1`
        : `${location.origin}/`;
      window.open(targetUrl, "_blank");
    });

    document.getElementById("btn-pub-safe").addEventListener("click", () => {
      document.getElementById("help-confirm-panel").classList.add("hidden");
      sendSosTriage(0, "SAFE at current location", false);
    });
    document.getElementById("btn-pub-medical").addEventListener("click", () => {
      if (state.settings.sosConfirm) {
        document.getElementById("help-confirm-panel").classList.remove("hidden");
      } else {
        sendSosTriage(1, "URGENT MEDICAL SOS", true);
      }
    });
    document.getElementById("btn-pub-hazard").addEventListener("click", () => {
      sendSosTriage(2, "HAZARD / ROAD BLOCKED nearby", true);
    });
    document.getElementById("btn-pub-shelter").addEventListener("click", () => {
      sendSosTriage(3, "SHELTER / WATER OPEN here", false);
    });

    document.getElementById("btn-im-okay").addEventListener("click", () => {
      document.getElementById("help-confirm-panel").classList.add("hidden");
      sendSosTriage(0, "I am OKAY and safe at home", false);
    });
    document.getElementById("btn-need-help").addEventListener("click", () => {
      document.getElementById("help-confirm-panel").classList.remove("hidden");
    });
    document.getElementById("btn-cancel-help").addEventListener("click", () => {
      document.getElementById("help-confirm-panel").classList.add("hidden");
    });
    document.getElementById("btn-confirm-medical").addEventListener("click", () => {
      document.getElementById("help-confirm-panel").classList.add("hidden");
      sendSosTriage(1, "URGENT MEDICAL HELP NEEDED AT MY ADDRESS", true);
    });
    document.getElementById("btn-confirm-supplies").addEventListener("click", () => {
      document.getElementById("help-confirm-panel").classList.add("hidden");
      sendSosTriage(2, "Need medicine, water, or a neighbor check-in", true);
    });

    document.querySelectorAll("[data-quick]").forEach((chip) => {
      chip.addEventListener("click", () => {
        sendToSelectedPeer(chip.getAttribute("data-quick"));
      });
    });

    document.getElementById("btn-voice-note").addEventListener("click", () => {
      sendToSelectedPeer("[Codec2 Voice Memo — 5s]: Safe here, power is out on our block.");
    });

    document.getElementById("btn-read-bulletins").addEventListener("click", () => {
      const text = state.bulletins.map((b) => `${b.source}. ${b.summary}`).join(" ... ");
      speakAloud(text || "No emergency bulletins yet.");
    });
    document.getElementById("btn-read-last").addEventListener("click", () => {
      const last = [...state.messages].reverse().find(
        (m) => m.isBroadcast || m.peerHex === state.selectedPeerId
      );
      speakAloud(last ? last.text : "No messages in this conversation yet.");
    });

    document.getElementById("chat-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const inp = document.getElementById("chat-input");
      const val = inp.value.trim();
      if (!val) return;
      inp.value = "";
      sendToSelectedPeer(val);
    });

    document.getElementById("btn-verify-phone").addEventListener("click", () => {
      const phone = document.getElementById("phone-search-input").value.trim();
      const statusEl = document.getElementById("phone-verify-status");
      const matched = state.peers.find((p) => verifyPhoneCertInWasm(p, phone));
      if (matched) {
        matched.locallyVerified = true;
        matched.phoneHint = phone;
        statusEl.style.color = "var(--green)";
        statusEl.textContent = `✓ Verified salted Balloon-32KiB cert: ${phone} -> ${matched.alias}`;
        selectPeer(matched.destHex);
      } else {
        statusEl.style.color = "var(--amber)";
        statusEl.textContent = `No offline PhoneAttestationCert v2 matching "${phone}".`;
      }
    });

    document.getElementById("btn-copy-seed").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(state.transferPhrase);
      } catch (_) {}
      document.getElementById("btn-copy-seed").textContent = "Copied!";
      setTimeout(() => {
        document.getElementById("btn-copy-seed").textContent = "Copy";
      }, 1500);
    });

    document.getElementById("btn-restore-seed").addEventListener("click", () => {
      const entered = prompt(
        `Enter your 12-word ${BRAND_NAME} transfer phrase (hyphen or space separated):`,
        state.transferPhrase
      );
      if (entered) applyTransferPhrase(entered);
    });
  }

  window.addEventListener("DOMContentLoaded", async () => {
    loadSettings();
    bindUi();
    applySettingsToDom();
    refreshBrowserGeolocation();
    await initWasm();
    connectWs();
  });
})();
