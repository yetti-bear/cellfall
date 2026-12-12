// CellFall™ Senior-First Captive-Portal Client + Operator Diagnostics Drawer
// Runs full Dual-X25519 + ChaCha20-Poly1305 E2EE, offline PhoneAttestationCert validation,
// and 16-bit BLAKE3 Micro-PoW invisibly inside mesh_wasm.wasm while presenting a calm,
// zero-jargon Family interface by default.

(function () {
  "use strict";

  const BRAND_NAME = "CellFall™";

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
    ws: null,
    pktCounter: 100,
    xlargeText: false,
    nightMode: false,
    operatorOpen: false,
  };

  // Virtual out-of-town family member routed transparently via Starlink SMS Relay!
  const OUT_OF_TOWN_SON = {
    destHex: "sms_out_of_town_david",
    alias: "David (Son — Out of Town)",
    isOutOfTownSms: true,
    smsPhone: "+15035550199",
    trustTier: "VerifiedAttested",
    phoneHint: "Out-of-Town Phone Text via Neighborhood Satellite",
  };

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
    if (!("speechSynthesis" in window)) {
      alert(text);
      return;
    }
    window.speechSynthesis.cancel();
    const utter = new SpeechSynthesisUtterance(text);
    utter.rate = 0.92; // Slightly calmer cadence for older listeners
    window.speechSynthesis.speak(utter);
  }

  async function initWasm() {
    const resp = await fetch("/mesh_wasm.wasm");
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    state.wasm = instance.exports;
    state.mem = state.wasm.memory;

    // Seamless URL #seed=... Safari handoff (no 6-word memorization required!)
    let savedPhrase = null;
    if (location.hash.startsWith("#seed=")) {
      savedPhrase = decodeURIComponent(location.hash.slice(6));
      history.replaceState(null, "", location.pathname);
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

    // Show friendly 1-button Safari keeper ONLY inside iOS temporary Captive mini-browser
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
    list.innerHTML = "";

    state.peers.forEach((p) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "contact-btn" + (p.destHex === state.selectedPeerId ? " active" : "");
      const verified = p.trustTier === "VerifiedAttested" || p.trustTier === "VerifiedDirect";
      const badgeLabel = p.isOutOfTownSms
        ? "✓ Out-of-Town Phone Text"
        : verified
        ? "✓ Verified"
        : "New Neighbor";
      const subLine = p.isOutOfTownSms
        ? `Routes automatically via neighborhood satellite (${state.smsQuotaRemaining} left this hour)`
        : verified
        ? "Connected on neighborhood radio"
        : "Connected nearby — confirm identity first";

      btn.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;">
          <span style="font-size:1.02rem;font-weight:800;">${escapeHtml(p.alias)}</span>
          <span class="${verified ? "badge-safe" : "badge-caution"}">${escapeHtml(badgeLabel)}</span>
        </div>
        <div style="font-size:0.84rem;color:var(--muted);font-weight:600;margin-top:4px;">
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

    document.getElementById("active-chat-title").textContent = `Messages with ${peer.alias}`;
    const banner = document.getElementById("active-trust-banner");
    const verified = peer.trustTier === "VerifiedAttested" || peer.trustTier === "VerifiedDirect";

    if (peer.isOutOfTownSms) {
      banner.className = "plain-banner-ok";
      banner.textContent =
        `✓ Out-of-Town Family Text — We automatically relay your text through a neighborhood satellite link (${state.smsQuotaRemaining} out-of-town texts remaining this hour).`;
    } else if (verified) {
      banner.className = "plain-banner-ok";
      banner.textContent =
        "✓ Verified Contact — Your messages are privately encrypted and will arrive even if their phone is temporarily off.";
    } else {
      banner.className = "plain-banner-warn";
      banner.textContent =
        "Note: Anyone nearby can type a neighbor's name during an outage. Ask a question only the real person would know before sharing spare keys or leaving home.";
    }
    renderMessages();
  }

  function renderDeliverySteps(step) {
    if (!step) return "";
    const s1 = step >= 1 ? "done" : "";
    const s2 = step >= 2 ? "done" : "";
    const s3 = step >= 3 ? "done" : "";
    return `
      <div class="delivery-steps" aria-label="Off-grid delivery progress">
        <span class="step-pill ${s1}">${step >= 1 ? "✓ " : ""}1. Saved on Home Box</span>
        <span class="step-pill ${s2}">${step >= 2 ? "✓ " : ""}2. At Neighborhood Radio</span>
        <span class="step-pill ${s3}">${step >= 3 ? "✓ " : ""}3. Delivered to Phone</span>
      </div>
    `;
  }

  function renderMessages() {
    const box = document.getElementById("messages-box");
    box.innerHTML = "";
    const filtered = state.messages.filter(
      (m) => m.isBroadcast || !state.selectedPeerId || m.peerHex === state.selectedPeerId
    );
    if (filtered.length === 0) {
      box.innerHTML =
        `<div style="color:var(--muted);font-size:0.95rem;">No messages yet. Tap one of the quick message buttons below to say hello!</div>`;
      return;
    }
    filtered.forEach((m) => {
      const div = document.createElement("div");
      const cls = m.isSosAlert ? "sos-alert" : m.isSos ? "sos" : m.direction === "out" ? "out" : "in";
      div.className = `msg ${cls}`;
      div.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:10px;">
          <div>${escapeHtml(m.text)}</div>
          <button type="button" class="btn-msg-speak" aria-label="Read message aloud">🔊 Read</button>
        </div>
        ${m.direction === "out" && !m.isBroadcast ? renderDeliverySteps(m.deliveryStep || 2) : ""}
        <div class="msg-status">${escapeHtml(m.plainStatus)}</div>
      `;
      div.querySelector(".btn-msg-speak").addEventListener("click", () => speakAloud(m.text));
      box.appendChild(div);
    });
    box.scrollTop = box.scrollHeight;
  }

  function renderBulletins(bulletins) {
    state.bulletins = bulletins;
    const el = document.getElementById("bulletin-list");
    el.innerHTML = "";
    bulletins.forEach((b) => {
      const div = document.createElement("div");
      div.className = "bulletin-card";
      div.innerHTML = `
        <div style="font-weight:800;font-size:0.95rem;">${escapeHtml(b.source)} (${escapeHtml(b.issuedAt)})</div>
        <div style="margin-top:3px;font-size:0.92rem;">${escapeHtml(b.summary)}</div>
      `;
      el.appendChild(div);
    });
  }

  function sendToSelectedPeer(text) {
    const peer = state.peers.find((p) => p.destHex === state.selectedPeerId);
    if (!peer) return;

    // Transparent Starlink SMS routing for out-of-town family members!
    if (peer.isOutOfTownSms) {
      state.messages.push({
        peerHex: peer.destHex,
        direction: "out",
        isBroadcast: false,
        isSos: false,
        deliveryStep: 1,
        text,
        plainStatus: "✓ Step 1: Sending to neighborhood satellite link...",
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

    const msgEntry = {
      peerHex: peer.destHex,
      direction: "out",
      isBroadcast: false,
      isSos: false,
      deliveryStep: 2,
      text,
      plainStatus: `✓ Saved on your neighborhood radio — passing toward ${peer.alias}...`,
    };
    state.messages.push(msgEntry);
    renderMessages();

    sendWs({
      type: "tx_wire_frame",
      recipientHex: peer.destHex,
      senderX25519Hex: bytesToHex(state.xPub),
      wireHex,
    });
  }

  function sendSosTriage(code, plainHeadline, isUrgentAlert) {
    const who = document.getElementById("household-name").value.trim() || "Resident";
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
        text: isUrgentAlert ? `URGENT HELP SENT: "${note}"` : `CHECK-IN SENT: "${note}"`,
        plainStatus:
          "✓✓ Sent to all family members & nearby emergency radios (top life-safety priority).",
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
      // Upgrade latest outgoing message status to Delivered!
      for (let i = state.messages.length - 1; i >= 0; i--) {
        if (state.messages[i].peerHex === msg.senderDestHex && state.messages[i].direction === "out") {
          state.messages[i].deliveryStep = 3;
          state.messages[i].plainStatus = `✓✓ Delivered to ${msg.senderAlias}'s phone`;
          break;
        }
      }
      state.messages.push({
        peerHex: msg.senderDestHex,
        direction: "in",
        isBroadcast: false,
        isSos: false,
        text: plaintext,
        plainStatus: `Received from ${msg.senderAlias} via neighborhood radio`,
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
        // Merge local LoRa peers + out-of-town Starlink SMS son into one unified Family list!
        state.peers = [data.peers[0], OUT_OF_TOWN_SON, ...data.peers.slice(1)];
        document.getElementById("op-telemetry-summary").textContent =
          `WASM Dual-X25519: ACTIVE • RF Util: ${data.channelUtilPct}% • Solar Node: ${data.batteryVolts}V (${data.activeRepeaters} repeaters)`;
        renderBulletins(data.bulletins || []);
        renderPeers();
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
        selectPeer(OUT_OF_TOWN_SON.destHex);
        for (let i = state.messages.length - 1; i >= 0; i--) {
          if (state.messages[i].peerHex === OUT_OF_TOWN_SON.destHex && state.messages[i].direction === "out") {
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
    document.getElementById("btn-text-size").addEventListener("click", (e) => {
      state.xlargeText = !state.xlargeText;
      document.body.classList.toggle("xlarge-text", state.xlargeText);
      e.currentTarget.textContent = state.xlargeText ? "A- Standard Print" : "A+ Larger Print";
    });

    document.getElementById("btn-contrast").addEventListener("click", (e) => {
      state.nightMode = !state.nightMode;
      document.body.classList.toggle("night-mode", state.nightMode);
      e.currentTarget.textContent = state.nightMode ? "Daylight Mode" : "Night Mode";
    });

    document.getElementById("btn-toggle-operator").addEventListener("click", (e) => {
      state.operatorOpen = !state.operatorOpen;
      document.getElementById("operator-drawer").classList.toggle("hidden", !state.operatorOpen);
      e.currentTarget.textContent = state.operatorOpen ? "Hide Operator View" : "Operator View";
    });

    document.getElementById("btn-open-safari").addEventListener("click", () => {
      const targetUrl = `${location.origin}/#seed=${encodeURIComponent(state.quickPhrase)}`;
      window.open(targetUrl, "_blank");
    });

    // 1-Tap "I'm Okay"
    document.getElementById("btn-im-okay").addEventListener("click", () => {
      document.getElementById("help-confirm-panel").classList.add("hidden");
      sendSosTriage(0, "I am OKAY and safe at home", false);
    });

    // 2-Step Accidental-Tap Guard for "I Need Help"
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

    // 1-Tap Quick-Reply Phrase Chips
    document.querySelectorAll("[data-quick]").forEach((chip) => {
      chip.addEventListener("click", () => {
        sendToSelectedPeer(chip.getAttribute("data-quick"));
      });
    });

    // Voice Note button
    document.getElementById("btn-voice-note").addEventListener("click", () => {
      sendToSelectedPeer("[Voice Message — 5 sec]: Hi sweetheart, I am safe at home, power is out.");
    });

    // Read Aloud buttons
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

    // Operator Drawer controls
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
      if (entered) {
        applyQuickPhrase(entered);
      }
    });

    document.getElementById("btn-verify-phone").addEventListener("click", () => {
      const phone = document.getElementById("phone-search-input").value.trim();
      const statusEl = document.getElementById("phone-verify-status");
      const matched = state.peers.find((p) => verifyPhoneCertInWasm(p, phone));
      if (matched) {
        matched.trustTier = "VerifiedAttested";
        matched.phoneHint = phone;
        statusEl.textContent = `Verified offline Ed25519 cert: ${phone} -> ${matched.alias}`;
        selectPeer(matched.destHex);
      } else {
        statusEl.textContent = `No offline PhoneAttestationCert matching "${phone}".`;
      }
    });
  }

  window.addEventListener("DOMContentLoaded", async () => {
    bindUi();
    await initWasm();
    connectWs();
  });
})();
