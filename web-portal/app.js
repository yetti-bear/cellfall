// CellFall™ Captive-Portal Client — General-Public Citizen Default + Settings-Enabled Senior-First Mode
// Executes Dual-X25519 + ChaCha20-Poly1305 E2EE, offline PhoneAttestationCert verification,
// and 14/16-bit BLAKE3 Micro-PoW inside mesh_wasm.wasm on HTTP captive portals.

(function () {
  "use strict";

  const BRAND_NAME = "CellFall™";
  const SETTINGS_KEY = "cellfall_settings_v1";

  const defaultSettings = {
    seniorMode: false,
    textSize: "standard", // "standard" | "large" | "xlarge"
    theme: "modern-dark", // "modern-dark" | "daylight"
    sosConfirm: false,
    readAloud: false,
    displayName: "Alex (SE Hawthorne)",
  };

  const state = {
    wasm: null,
    mem: null,
    seed32: new Uint8Array(32),
    destHex: "",
    edPub: new Uint8Array(32),
    xPub: new Uint8Array(32),
    quickPhrase: "",
    trustRootEdPub: null,
    peers: [],
    selectedPeerId: null,
    messages: [],
    bulletins: [],
    smsQuotaRemaining: 3,
    channelUtilPct: 7,
    batteryVolts: "3.34",
    activeRepeaters: 20,
    ws: null,
    pktCounter: 100,
    operatorOpen: false,
    hasStoredSettings: false,
    settings: { ...defaultSettings },
  };

  // Out-of-area contact routed transparently through neighborhood Starlink SMS gateway!
  const OUT_OF_AREA_CONTACT = {
    destHex: "sms_out_of_area_david",
    alias: "David Chen (Out-of-Area SMS)",
    isOutOfTownSms: true,
    smsPhone: "+15035550199",
    trustTier: "VerifiedAttested",
    hops: 2,
    snrDb: 8,
    phoneHint: "Starlink 2-Way SMS Relay",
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

    // Support caregiver pre-enabled URL (#senior=1)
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
      : "// OFF-GRID EMERGENCY MESH";

    document.getElementById("triage-section-title").textContent = s.seniorMode
      ? "1. Quick Family & Neighbor Check-In"
      : "Emergency Triage & Neighborhood Broadcast";

    document.getElementById("plain-connection-status").textContent = s.seniorMode
      ? "✓ Connected to Neighborhood Radio — Working even while cell towers are down"
      : `Connected • ${state.activeRepeaters} Nearby Nodes • ${state.channelUtilPct}% Airtime • Starlink SMS Ready`;

    const nameInput = document.getElementById("household-name");
    if (nameInput && s.displayName) {
      nameInput.value = s.displayName;
    }

    // Sync modal controls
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
    const clean = hex.trim();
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

  async function initWasm() {
    const resp = await fetch("/mesh_wasm.wasm");
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    state.wasm = instance.exports;
    state.mem = state.wasm.memory;

    let savedPhrase = null;
    if (location.hash.includes("seed=")) {
      const m = location.hash.match(/seed=([^&]+)/);
      if (m) savedPhrase = decodeURIComponent(m[1]);
    }
    if (!savedPhrase) {
      try {
        savedPhrase = localStorage.getItem("cellfall_quick_phrase");
      } catch (_) {}
    }

    if (!savedPhrase) {
      const ent6 = new Uint8Array(6);
      crypto.getRandomValues(ent6);
      const entPtr = allocWrite(ent6);
      const outPtr = state.wasm.wasm_alloc(96);
      const len = state.wasm.wasm_encode_quick_phrase(entPtr, outPtr, 96);
      savedPhrase = new TextDecoder().decode(readSlice(outPtr, len));
      state.wasm.wasm_free(entPtr, 6);
      state.wasm.wasm_free(outPtr, 96);
    }

    applyQuickPhrase(savedPhrase);

    const ua = navigator.userAgent || "";
    if (ua.includes("CaptiveNetworkSupport")) {
      document.getElementById("ios-safari-handoff").classList.remove("hidden");
    }

    logWire(
      `WASM Dual-X25519 engine ready (${(bytes.byteLength / 1024).toFixed(1)} KB) -> Dest ${state.destHex.slice(0, 16)}...`
    );
  }

  function applyQuickPhrase(phrase) {
    const enc = new TextEncoder().encode(phrase.trim());
    const pPtr = allocWrite(enc);
    const seedPtr = state.wasm.wasm_alloc(32);
    const dstPtr = state.wasm.wasm_alloc(16);
    const edPtr = state.wasm.wasm_alloc(32);
    const xPtr = state.wasm.wasm_alloc(32);

    const rc = state.wasm.wasm_identity_from_quick_phrase(
      pPtr,
      enc.length,
      seedPtr,
      dstPtr,
      edPtr,
      xPtr
    );
    if (rc === 0) {
      state.quickPhrase = phrase.trim();
      state.seed32 = readSlice(seedPtr, 32);
      state.destHex = bytesToHex(readSlice(dstPtr, 16));
      state.edPub = readSlice(edPtr, 32);
      state.xPub = readSlice(xPtr, 32);
      document.getElementById("quick-seed-display").textContent = state.quickPhrase;
      try {
        localStorage.setItem("cellfall_quick_phrase", state.quickPhrase);
      } catch (_) {}
    } else {
      alert(`Invalid 6-word ${BRAND_NAME} emergency recovery phrase.`);
    }

    state.wasm.wasm_free(pPtr, Math.max(enc.length, 1));
    state.wasm.wasm_free(seedPtr, 32);
    state.wasm.wasm_free(dstPtr, 16);
    state.wasm.wasm_free(edPtr, 32);
    state.wasm.wasm_free(xPtr, 32);
  }

  function verifyPhoneCertInWasm(peer, phoneInput) {
    if (!peer.certHex || !state.trustRootEdPub) return false;
    const rootPtr = allocWrite(state.trustRootEdPub);
    const certBytes = hexToBytes(peer.certHex);
    const certPtr = allocWrite(certBytes);
    const phoneBytes = new TextEncoder().encode(phoneInput);
    const phonePtr = allocWrite(phoneBytes);
    const outDestPtr = state.wasm.wasm_alloc(16);

    const rc = state.wasm.wasm_verify_phone_cert(
      rootPtr,
      certPtr,
      phonePtr,
      phoneBytes.length,
      200,
      outDestPtr
    );
    const matchedDest = bytesToHex(readSlice(outDestPtr, 16));

    state.wasm.wasm_free(rootPtr, 32);
    state.wasm.wasm_free(certPtr, certBytes.length);
    state.wasm.wasm_free(phonePtr, Math.max(phoneBytes.length, 1));
    state.wasm.wasm_free(outDestPtr, 16);

    return rc === 0 && matchedDest === peer.destHex;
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
      const verified = p.trustTier === "VerifiedAttested" || p.trustTier === "VerifiedDirect";
      const badgeLabel = p.isOutOfTownSms
        ? `✓ SMS (${state.smsQuotaRemaining}/hr)`
        : verified
        ? "✓ Verified"
        : "Unverified";

      let subLine;
      if (senior) {
        subLine = p.isOutOfTownSms
          ? `Routes automatically via neighborhood satellite (${state.smsQuotaRemaining} left)`
          : verified
          ? "Connected on neighborhood radio"
          : "Connected nearby — confirm identity first";
      } else {
        subLine = p.isOutOfTownSms
          ? `Starlink 2-Way Carrier SMS • ${state.smsQuotaRemaining}/3 left this hour`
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
    const verified = peer.trustTier === "VerifiedAttested" || peer.trustTier === "VerifiedDirect";

    if (peer.isOutOfTownSms) {
      banner.className = "plain-banner-ok";
      banner.textContent = senior
        ? `✓ Out-of-Area Family Text — Sent automatically through a neighborhood satellite link (${state.smsQuotaRemaining} remaining this hour).`
        : `✓ Starlink 2-Way SMS Relay — Routes compact 160-char GSM-7 check-ins off-grid (${state.smsQuotaRemaining}/3 remaining this hour).`;
    } else if (verified) {
      banner.className = "plain-banner-ok";
      banner.textContent = senior
        ? "✓ Verified Contact — Your messages are private and arrive even if their phone is temporarily off."
        : "✓ Verified Contact — End-to-end encrypted (Dual-X25519 + ChaCha20-Poly1305) with 72h repeater DTN mailbox backup.";
    } else {
      banner.className = "plain-banner-warn";
      banner.textContent = senior
        ? "Note: Anyone nearby can type a neighbor's name during an outage. Ask a personal question before sharing spare keys."
        : "⚠ Unverified Local Peer (QoS P2 + Micro-PoW) — Confirm identity before sharing sensitive location or access details.";
    }
    renderMessages();
  }

  function renderDeliverySteps(step) {
    if (!step) return "";
    const senior = state.settings.seniorMode;
    const labels = senior
      ? ["1. Saved on Home Box", "2. At Neighborhood Radio", "3. Delivered to Phone"]
      : ["1. Queued on Node", "2. Relayed Over 915 MHz", "3. Delivered (ACK)"];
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
        ${m.direction === "out" && !m.isBroadcast ? renderDeliverySteps(m.deliveryStep || 2) : ""}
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
      const div = document.createElement("div");
      div.className = "bulletin-card";
      div.innerHTML = `
        <div style="font-weight:800;font-size:0.9rem;">${escapeHtml(b.source)} (${escapeHtml(b.issuedAt)})</div>
        <div style="margin-top:3px;font-size:0.86rem;">${escapeHtml(b.summary)}</div>
      `;
      el.appendChild(div);
    });
  }

  function sendToSelectedPeer(text) {
    const peer = state.peers.find((p) => p.destHex === state.selectedPeerId);
    if (!peer) return;

    if (peer.isOutOfTownSms) {
      state.messages.push({
        peerHex: peer.destHex,
        direction: "out",
        isBroadcast: false,
        isSos: false,
        deliveryStep: 1,
        text,
        plainStatus: "Routing to neighborhood Starlink SMS gateway...",
      });
      renderMessages();
      sendWs({
        type: "tx_sms_relay",
        senderDestHex: state.destHex,
        toPhone: peer.smsPhone,
        body: `${document.getElementById("household-name").value.trim()}: ${text}`.slice(0, 130),
      });
      return;
    }

    const verified = peer.trustTier === "VerifiedAttested" || peer.trustTier === "VerifiedDirect";
    const qos = verified ? 1 : 2;
    const powBits = verified ? 0 : 14;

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
    const t0 = performance.now();
    const frameLen = state.wasm.wasm_seal_unicast_frame(
      seedPtr,
      dstPtr,
      rxXPtr,
      ephemPtr,
      qos,
      powBits,
      state.pktCounter,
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
      `TX UNICAST ${frameLen}B (44B hdr + ${frameLen - 44}B AEAD${powBits ? "+PoW" : ""}, ${elapsedMs}ms) -> hdr=${wireHex.slice(0, 24)}...`
    );

    state.messages.push({
      peerHex: peer.destHex,
      direction: "out",
      isBroadcast: false,
      isSos: false,
      deliveryStep: 2,
      text,
      plainStatus: `Encrypted & relaying toward ${peer.alias}...`,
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
    const who = document.getElementById("household-name").value.trim() || "Citizen";
    const note = `${who}: ${plainHeadline}`;
    const noteBytes = new TextEncoder().encode(note);

    const seedPtr = allocWrite(state.seed32);
    const notePtr = allocWrite(noteBytes);
    const outPtr = state.wasm.wasm_alloc(300);
    const nowS = Math.floor(Date.now() / 1000);

    const frameLen = state.wasm.wasm_build_sos_triage_frame(
      seedPtr,
      code,
      45523064,
      -122676483,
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
      logWire(`TX P0_SOS BROADCAST ${frameLen}B -> hdr=${wireHex.slice(0, 24)}...`);
      state.messages.push({
        peerHex: null,
        direction: "out",
        isBroadcast: true,
        isSos: !isUrgentAlert,
        isSosAlert: Boolean(isUrgentAlert),
        text: isUrgentAlert ? `EMERGENCY ALERT SENT: "${note}"` : `BROADCAST SENT: "${note}"`,
        plainStatus:
          "✓✓ Broadcast across 915 MHz mesh & bridged to nearby Meshtastic radios (P0 priority).",
      });
      renderMessages();
      sendWs({ type: "tx_sos_frame", triageLabel: plainHeadline, note, wireHex });
    }
  }

  function decryptIncomingFrame(msg) {
    const wireBytes = hexToBytes(msg.wireHex);
    const senderX = hexToBytes(msg.senderX25519Hex);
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
      logWire(`RX E2EE UNICAST ${wireBytes.length}B from ${msg.senderAlias} -> AEAD Verified`);
      for (let i = state.messages.length - 1; i >= 0; i--) {
        if (state.messages[i].peerHex === msg.senderDestHex && state.messages[i].direction === "out") {
          state.messages[i].deliveryStep = 3;
          state.messages[i].plainStatus = `✓✓ Delivered to ${msg.senderAlias}`;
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
      sendWs({
        type: "register_portal_client",
        destHex: state.destHex,
        ed25519Hex: bytesToHex(state.edPub),
        x25519Hex: bytesToHex(state.xPub),
      });
    });

    ws.addEventListener("message", (ev) => {
      const data = JSON.parse(ev.data);
      if (data.type === "mesh_state") {
        state.trustRootEdPub = hexToBytes(data.trustRootEd25519Hex);
        state.channelUtilPct = data.channelUtilPct;
        state.batteryVolts = data.batteryVolts;
        state.activeRepeaters = data.activeRepeaters;

        // If node firmware/gateway explicitly pre-flagged defaultSeniorMode AND user has no saved pref yet:
        if (data.defaultSeniorMode === true && !state.hasStoredSettings) {
          activateSeniorPreset(true, false);
        }

        state.peers = [data.peers[0], OUT_OF_AREA_CONTACT, ...data.peers.slice(1)];
        document.getElementById("op-telemetry-summary").textContent =
          `WASM Dual-X25519: ACTIVE • RF Util: ${data.channelUtilPct}% • Solar Node: ${data.batteryVolts}V (${data.activeRepeaters} repeaters)`;
        renderBulletins(data.bulletins || []);
        applySettingsToDom();
        if (!state.selectedPeerId && state.peers.length > 0) {
          selectPeer(state.peers[0].destHex);
        }
      } else if (data.type === "rx_wire_frame") {
        decryptIncomingFrame(data);
      } else if (data.type === "delivery_ack") {
        for (let i = state.messages.length - 1; i >= 0; i--) {
          if (state.messages[i].peerHex === data.recipientHex && state.messages[i].direction === "out") {
            state.messages[i].deliveryStep = 3;
            break;
          }
        }
        renderMessages();
        logWire(`RX DELIVERY_ACK across ${data.hops} hops (ToA ${data.toaMs} ms)`);
      } else if (data.type === "sms_relay_result") {
        state.smsQuotaRemaining = data.quotaRemaining;
        renderPeers();
        selectPeer(OUT_OF_AREA_CONTACT.destHex);
        for (let i = state.messages.length - 1; i >= 0; i--) {
          if (state.messages[i].peerHex === OUT_OF_AREA_CONTACT.destHex && state.messages[i].direction === "out") {
            state.messages[i].deliveryStep = data.accepted ? 3 : 1;
            state.messages[i].plainStatus = `✓✓ ${data.message}`;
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
    // Settings Modal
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

    // Master Senior-First Mode Switch
    document.getElementById("chk-senior-mode").addEventListener("change", (e) => {
      activateSeniorPreset(e.target.checked, true);
    });

    // Granular Accessibility & Display Settings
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
      state.settings.displayName = e.target.value.trim() || "Alex (SE Hawthorne)";
      saveSettings();
    });

    document.getElementById("btn-copy-senior-link").addEventListener("click", async (e) => {
      const link = `${location.origin}/#senior=1&seed=${encodeURIComponent(state.quickPhrase)}`;
      try {
        await navigator.clipboard.writeText(link);
      } catch (_) {}
      const btn = e.currentTarget;
      btn.textContent = "Copied Link!";
      setTimeout(() => {
        btn.textContent = "Copy Pre-Enabled Senior Link";
      }, 1500);
    });

    document.getElementById("btn-toggle-operator").addEventListener("click", (e) => {
      state.operatorOpen = !state.operatorOpen;
      document.getElementById("operator-drawer").classList.toggle("hidden", !state.operatorOpen);
      e.currentTarget.textContent = state.operatorOpen ? "Hide Advanced" : "Advanced / RF";
    });

    document.getElementById("btn-open-safari").addEventListener("click", () => {
      const seniorParam = state.settings.seniorMode ? "senior=1&" : "";
      const targetUrl = `${location.origin}/#${seniorParam}seed=${encodeURIComponent(state.quickPhrase)}`;
      window.open(targetUrl, "_blank");
    });

    // General-Public 4-Way Triage Buttons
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

    // Senior-First Mode 2-Button Check-In + Mandatory 2-Step Accidental-Tap Guard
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

    // Quick-Reply Chips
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

    // Inline Offline Phone Certificate Verification
    document.getElementById("btn-verify-phone").addEventListener("click", () => {
      const phone = document.getElementById("phone-search-input").value.trim();
      const statusEl = document.getElementById("phone-verify-status");
      const matched = state.peers.find((p) => verifyPhoneCertInWasm(p, phone));
      if (matched) {
        matched.trustTier = "VerifiedAttested";
        matched.phoneHint = phone;
        statusEl.style.color = "var(--green)";
        statusEl.textContent = `✓ Verified offline Ed25519 cert: ${phone} -> ${matched.alias}`;
        selectPeer(matched.destHex);
      } else {
        statusEl.style.color = "var(--amber)";
        statusEl.textContent = `No offline PhoneAttestationCert matching "${phone}".`;
      }
    });

    // Operator Drawer seed backup/restore
    document.getElementById("btn-copy-seed").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(state.quickPhrase);
      } catch (_) {}
      document.getElementById("btn-copy-seed").textContent = "Copied!";
      setTimeout(() => {
        document.getElementById("btn-copy-seed").textContent = "Copy";
      }, 1500);
    });

    document.getElementById("btn-restore-seed").addEventListener("click", () => {
      const entered = prompt(
        `Enter your 6-word ${BRAND_NAME} emergency seed phrase (hyphen or space separated):`,
        state.quickPhrase
      );
      if (entered) applyQuickPhrase(entered);
    });
  }

  window.addEventListener("DOMContentLoaded", async () => {
    loadSettings();
    bindUi();
    applySettingsToDom();
    await initWasm();
    connectWs();
  });
})();
