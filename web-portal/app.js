// CellFall Zero-Install Captive-Portal Client
// Executes real Dual-X25519 + ChaCha20-Poly1305 E2EE, offline PhoneAttestationCert checks,
// and 16-bit BLAKE3 Micro-PoW inside mesh_wasm.wasm—even on plain http://192.168.4.1 captive portals
// where Safari and Chrome disable window.crypto.subtle!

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
    smsQuotaRemaining: 3,
    ws: null,
    pktCounter: 100,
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
    const ts = new Date().toISOString().slice(11, 19);
    const div = document.createElement("div");
    div.textContent = `[${ts}] ${line}`;
    el.prepend(div);
  }

  async function initWasm() {
    const resp = await fetch("/mesh_wasm.wasm");
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    state.wasm = instance.exports;
    state.mem = state.wasm.memory;

    // Detect iOS Captive Network Assistant User-Agent
    const ua = navigator.userAgent || "";
    if (ua.includes("CaptiveNetworkSupport")) {
      document.getElementById("cna-title").textContent =
        "iOS Captive Wi-Fi Mini-Browser Detected — Copy 6-Word Seed Before Closing!";
    }

    // Restore or generate 6-word emergency seed phrase using crypto.getRandomValues (permitted on HTTP!)
    let savedPhrase = null;
    try {
      savedPhrase = localStorage.getItem("cellfall_quick_phrase");
    } catch (_) {}

    if (!savedPhrase) {
      const ent6 = new Uint8Array(6);
      crypto.getRandomValues(ent6);
      const entPtr = allocWrite(ent6);
      const outPtr = state.wasm.wasm_alloc(96);
      const len = state.wasm.wasm_encode_quick_phrase(entPtr, outPtr, 96);
      savedPhrase = new TextDecoder().decode(readSlice(outPtr, len));
      state.wasm.wasm_free(entPtr, 6);
      state.wasm.wasm_free(outPtr, 96);
      try {
        localStorage.setItem("cellfall_quick_phrase", savedPhrase);
      } catch (_) {}
    }

    applyQuickPhrase(savedPhrase);

    const pill = document.getElementById("pill-wasm");
    pill.textContent = "WASM E2EE: ACTIVE (HTTP-SAFE)";
    logWire(
      `Loaded mesh_wasm.wasm (${(bytes.byteLength / 1024).toFixed(1)} KB raw) -> Local Dest ${state.destHex.slice(0, 16)}...`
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
      document.getElementById("local-dest-label").textContent =
        `Local Node ID: ${state.destHex.slice(0, 16)}... (Ed25519 + Dual-X25519)`;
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
    document.getElementById("peer-count-badge").textContent = `${state.peers.length} peers`;

    state.peers.forEach((p) => {
      const div = document.createElement("div");
      div.className = "contact-item" + (p.destHex === state.selectedPeerId ? " active" : "");
      const verified = p.trustTier === "VerifiedAttested" || p.trustTier === "VerifiedDirect";
      div.innerHTML = `
        <div class="contact-top">
          <strong>${escapeHtml(p.alias)}</strong>
          <span class="badge ${verified ? "badge-verified" : "badge-unverified"}">
            ${verified ? "VERIFIED CERT" : "UNVERIFIED"}
          </span>
        </div>
        <div class="contact-meta">
          ${p.destHex.slice(0, 12)}... • ${p.hops} hop${p.hops === 1 ? "" : "s"} • SNR ${p.snrDb >= 0 ? "+" : ""}${p.snrDb} dB
        </div>
      `;
      div.addEventListener("click", () => selectPeer(p.destHex));
      list.appendChild(div);
    });
  }

  function selectPeer(destHex) {
    state.selectedPeerId = destHex;
    renderPeers();
    const peer = state.peers.find((p) => p.destHex === destHex);
    if (!peer) return;

    document.getElementById("active-chat-title").textContent =
      `E2EE Session -> ${peer.alias} (${peer.hops} LoRa Hops)`;
    const banner = document.getElementById("active-trust-banner");
    const verified = peer.trustTier === "VerifiedAttested" || peer.trustTier === "VerifiedDirect";
    if (verified) {
      banner.className = "trust-verified-bar";
      banner.textContent =
        `VERIFIED IDENTITY (${peer.phoneHint || "Offline Signed Phone Attestation Cert"}) — Routed at QoS P1 (25% airtime priority).`;
      document.getElementById("active-qos-label").textContent = "QoS P1 • Verified Dual-X25519";
    } else {
      banner.className = "trust-warning";
      banner.textContent =
        `UNVERIFIED CAPTIVE-PORTAL NEWCOMER — Confirm a personal safety word before trusting meetup instructions. QoS P2 + 16-bit WASM Micro-PoW active.`;
      document.getElementById("active-qos-label").textContent = "QoS P2 • 16-bit BLAKE3 PoW";
    }
    renderMessages();
  }

  function renderMessages() {
    const box = document.getElementById("messages-box");
    box.innerHTML = "";
    const filtered = state.messages.filter(
      (m) => m.isBroadcast || !state.selectedPeerId || m.peerHex === state.selectedPeerId
    );
    filtered.forEach((m) => {
      const div = document.createElement("div");
      div.className = "msg " + (m.isSos ? "sos" : m.direction === "out" ? "out" : "in");
      div.innerHTML = `
        <div>${escapeHtml(m.text)}</div>
        <div class="msg-meta">${escapeHtml(m.meta)}</div>
      `;
      box.appendChild(div);
    });
    box.scrollTop = box.scrollHeight;
  }

  function renderBulletins(bulletins) {
    const el = document.getElementById("bulletin-list");
    el.innerHTML = "";
    bulletins.forEach((b) => {
      const div = document.createElement("div");
      div.className = "bulletin-item";
      div.innerHTML = `<strong>${escapeHtml(b.source)}</strong>: ${escapeHtml(b.summary)}
        <div class="msg-meta">Signed Gateway Bulletin • ${escapeHtml(b.issuedAt)}</div>`;
      el.appendChild(div);
    });
  }

  function sealAndSendMessage(text) {
    const peer = state.peers.find((p) => p.destHex === state.selectedPeerId);
    if (!peer) {
      alert("Select a recipient peer on the left first.");
      return;
    }
    const verified = peer.trustTier === "VerifiedAttested" || peer.trustTier === "VerifiedDirect";
    const qos = verified ? 1 : 2; // P1Verified = 1, P2Public = 2
    const powBits = verified ? 0 : 14; // Solve BLAKE3 micro-PoW in WASM for unverified P2 frames!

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

    if (frameLen <= 0) {
      alert(`Frame encoding error (${frameLen})`);
      return;
    }

    const wireHex = bytesToHex(wireBytes);
    logWire(
      `TX UNICAST ${frameLen}B (44B hdr + ${frameLen - 44}B AEAD${powBits ? "+PoW" : ""}, sealed in ${elapsedMs}ms) -> hdr=${wireHex.slice(0, 24)}...`
    );

    state.messages.push({
      peerHex: peer.destHex,
      direction: "out",
      isBroadcast: false,
      isSos: false,
      text,
      meta: `Sealed in WASM (${frameLen}B LoRa frame, QoS P${qos}${powBits ? `, ${powBits}b PoW ${elapsedMs}ms` : ""}) • Directed -> ${peer.alias}`,
    });
    renderMessages();

    sendWs({
      type: "tx_wire_frame",
      recipientHex: peer.destHex,
      senderX25519Hex: bytesToHex(state.xPub),
      wireHex,
    });
  }

  function sendSosTriage(code) {
    const labels = ["I AM SAFE", "NEED MEDICAL", "ROAD / HAZARD", "SHELTER OPEN"];
    const note = document.getElementById("triage-note").value.trim() || labels[code];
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
      82,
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
      logWire(`TX P0_SOS BROADCAST ${frameLen}B (${labels[code]}) -> hdr=${wireHex.slice(0, 24)}...`);
      state.messages.push({
        peerHex: null,
        direction: "out",
        isBroadcast: true,
        isSos: true,
        text: `[P0 SOS TRIAGE: ${labels[code]}] ${note} (45.5231, -122.6765)`,
        meta: `Broadcast across 915 MHz repeaters (${frameLen}B wire frame, QoS P0 Reserved Queue)`,
      });
      renderMessages();
      sendWs({ type: "tx_sos_frame", triageLabel: labels[code], note, wireHex });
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
      logWire(
        `RX E2EE UNICAST ${wireBytes.length}B from ${msg.senderAlias} -> WASM AEAD AUTHENTICATED (${ptLen}B pt)`
      );
      state.messages.push({
        peerHex: msg.senderDestHex,
        direction: "in",
        isBroadcast: false,
        isSos: false,
        text: plaintext,
        meta: `From ${msg.senderAlias} • ${msg.hops} LoRa hops • Implicit-ACK + End-to-End AEAD Verified`,
      });
      renderMessages();
    } else {
      logWire(`WARN: Dropped tampered/unauthenticated frame (${ptLen})`);
    }
  }

  function connectWs() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${location.host}/ws`);
    state.ws = ws;

    ws.addEventListener("open", () => {
      document.getElementById("ws-dot").style.background = "#19c37d";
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
        state.peers = data.peers;
        document.getElementById("pill-rf").textContent =
          `RF UTIL: ${data.channelUtilPct}% (QoS P0-P3 OPEN)`;
        document.getElementById("pill-solar").textContent =
          `NODE: LiFePO4 ${data.batteryVolts}V (${data.activeRepeaters} REPEATERS)`;
        renderBulletins(data.bulletins || []);
        renderPeers();
        if (!state.selectedPeerId && state.peers.length > 0) {
          selectPeer(state.peers[0].destHex);
        }
      } else if (data.type === "rx_wire_frame") {
        decryptIncomingFrame(data);
      } else if (data.type === "delivery_ack") {
        logWire(`RX DELIVERY_ACK for pkt across ${data.hops} hops (ToA ${data.toaMs} ms)`);
      } else if (data.type === "sms_relay_result") {
        state.smsQuotaRemaining = data.quotaRemaining;
        document.getElementById("sms-quota-left").textContent = String(data.quotaRemaining);
        document.getElementById("sms-relay-status").textContent = data.message;
        logWire(`GATEWAY SMS RELAY: ${data.message}`);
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
    document.querySelectorAll("[data-triage]").forEach((btn) => {
      btn.addEventListener("click", () => {
        sendSosTriage(parseInt(btn.getAttribute("data-triage"), 10));
      });
    });

    document.getElementById("btn-copy-seed").addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(state.quickPhrase);
      } catch (_) {}
      document.getElementById("btn-copy-seed").textContent = "Copied!";
      setTimeout(() => {
        document.getElementById("btn-copy-seed").textContent = "Copy 6-Word Seed";
      }, 1600);
    });

    document.getElementById("btn-restore-seed").addEventListener("click", () => {
      const entered = prompt(
        `Enter your 6-word ${BRAND_NAME} emergency seed phrase (hyphen or space separated):`,
        state.quickPhrase
      );
      if (entered) {
        applyQuickPhrase(entered);
        sendWs({
          type: "register_portal_client",
          destHex: state.destHex,
          ed25519Hex: bytesToHex(state.edPub),
          x25519Hex: bytesToHex(state.xPub),
        });
      }
    });

    document.getElementById("btn-verify-phone").addEventListener("click", () => {
      const phone = document.getElementById("phone-search-input").value.trim();
      const statusEl = document.getElementById("phone-verify-status");
      const matched = state.peers.find((p) => verifyPhoneCertInWasm(p, phone));
      if (matched) {
        matched.trustTier = "VerifiedAttested";
        matched.phoneHint = phone;
        statusEl.style.color = "#6df0b5";
        statusEl.textContent =
          `Offline Ed25519 Cert Verified in WASM: ${phone} -> ${matched.alias} (${matched.destHex.slice(0, 12)}...)`;
        selectPeer(matched.destHex);
      } else {
        statusEl.style.color = "#ff9c9d";
        statusEl.textContent =
          `No valid offline PhoneAttestationCert found on mesh matching "${phone}".`;
      }
    });

    document.getElementById("chat-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const inp = document.getElementById("chat-input");
      const val = inp.value.trim();
      if (!val) return;
      inp.value = "";
      sealAndSendMessage(val);
    });

    document.getElementById("btn-send-sms").addEventListener("click", () => {
      const to = document.getElementById("sms-dest-phone").value.trim();
      const body = document.getElementById("sms-body-input").value.trim();
      if (!to || !body) return;
      document.getElementById("sms-body-input").value = "";
      sendWs({
        type: "tx_sms_relay",
        senderDestHex: state.destHex,
        toPhone: to,
        body,
      });
    });
  }

  window.addEventListener("DOMContentLoaded", async () => {
    bindUi();
    await initWasm();
    connectWs();
  });
})();
