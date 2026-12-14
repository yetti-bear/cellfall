// CellFall™ Captive-Portal Client — General-Public Citizen Default + Settings-Enabled Senior-First Mode
// Executes Wire v2 (48B header) Hedged Dual-X25519 + ChaCha20-Poly1305 E2EE, salted Balloon-64KiBx32
// PhoneAttestationCert v2 verification, Ed25519 DeliveryAckReceipt & SignedBulletin verification,
// non-extractable WebCrypto IndexedDB key wrapping, and persistent IndexedDB offline DTN outbox.

(function () {
  "use strict";

  const BRAND_NAME = "CellFall™";
  const SETTINGS_KEY = "cellfall_settings_v1";
  const LEGACY_DEVICE_SEED_KEY = "cellfall_device_seed_hex_v2";
  const LEGACY_TRANSFER_PHRASE_KEY = "cellfall_transfer_phrase_v2";
  const PINNED_TRUST_ROOT_KEY = "cellfall_pinned_trust_root_v3";
  const PINNED_GATEWAY_KEY = "cellfall_pinned_gateway_ed_v3";
  const USER_SMS_CONTACTS_KEY = "cellfall_user_sms_contacts_v1";
  const IDB_NAME = "cellfall_portal_v3";
  const IDB_VERSION = 1;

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
    idb: null,
    vaultCryptoKey: null,
    defaultPowBits: 16,
    wireHeaderLen: 48,
    seed32: new Uint8Array(32),
    destHex: "",
    edPub: new Uint8Array(32),
    xPub: new Uint8Array(32),
    transferPhrase: "",
    // P2-11: Production pinned trust/gateway keys are NEVER overwritten by server `demoMode` or `currentDay`!
    pinnedTrustRootEdPub: null,
    pinnedGatewayEdPub: null,
    ephemeralDemoTrustRootEdPub: null,
    ephemeralDemoGatewayEdPub: null,
    pinnedPeerKeys: new Map(), // destHex -> { x25519Hex, ed25519Hex, verified }
    demoMode: false,
    rfLinkAttached: false,
    wormholeConnected: false,
    smsProviderReady: false,
    cachedGeo: null,
    peers: [],
    userSmsContacts: [],
    selectedPeerId: null,
    messages: [],
    verifiedBulletins: [], // [{ issuedAt, verifiedText }] — ONLY WASM-verified signed text (`P2-22`)!
    smsQuotaRemaining: 3,
    channelUtilPct: 0,
    batteryVolts: null, // P2-04: null unless real hardware telemetry or explicit demoMode!
    activeRepeaters: 0,
    ws: null,
    wsReconnectMs: 1500,
    wsReconnectTimer: null,
    operatorOpen: false,
    hasStoredSettings: false,
    settings: { ...defaultSettings },
  };

  function currentBrowserDay() {
    // P2-11: Always compute certificate validity day from local browser clock, never untrusted server JSON!
    return Math.floor(Date.now() / 86400000) & 0xffff;
  }

  function randomU32() {
    const arr = new Uint32Array(1);
    crypto.getRandomValues(arr);
    return arr[0] >>> 0;
  }

  function activeTrustRoot() {
    return state.pinnedTrustRootEdPub || state.ephemeralDemoTrustRootEdPub;
  }

  function activeGatewayKey() {
    return state.pinnedGatewayEdPub || state.ephemeralDemoGatewayEdPub;
  }

  // ---------------------------------------------------------------------------
  // IndexedDB Non-Extractable WebCrypto Identity Vault (`P2-37`) & Outbox (`P2-13`)
  // ---------------------------------------------------------------------------

  function openPortalDb() {
    return new Promise((resolve) => {
      if (!("indexedDB" in window)) {
        resolve(null);
        return;
      }
      try {
        const req = indexedDB.open(IDB_NAME, IDB_VERSION);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains("vault")) {
            db.createObjectStore("vault");
          }
          if (!db.objectStoreNames.contains("outbox")) {
            db.createObjectStore("outbox", { keyPath: "id" });
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
      } catch (_) {
        resolve(null);
      }
    });
  }

  function idbGet(storeName, key) {
    return new Promise((resolve) => {
      if (!state.idb) return resolve(null);
      try {
        const tx = state.idb.transaction(storeName, "readonly");
        const req = tx.objectStore(storeName).get(key);
        req.onsuccess = () => resolve(req.result ?? null);
        req.onerror = () => resolve(null);
      } catch (_) {
        resolve(null);
      }
    });
  }

  function idbPut(storeName, value, key) {
    return new Promise((resolve) => {
      if (!state.idb) return resolve(false);
      try {
        const tx = state.idb.transaction(storeName, "readwrite");
        const store = tx.objectStore(storeName);
        if (key !== undefined) store.put(value, key);
        else store.put(value);
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      } catch (_) {
        resolve(false);
      }
    });
  }

  function idbDelete(storeName, key) {
    return new Promise((resolve) => {
      if (!state.idb) return resolve(false);
      try {
        const tx = state.idb.transaction(storeName, "readwrite");
        tx.objectStore(storeName).delete(key);
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      } catch (_) {
        resolve(false);
      }
    });
  }

  function idbGetAll(storeName) {
    return new Promise((resolve) => {
      if (!state.idb) return resolve([]);
      try {
        const tx = state.idb.transaction(storeName, "readonly");
        const req = tx.objectStore(storeName).getAll();
        req.onsuccess = () => resolve(Array.isArray(req.result) ? req.result : []);
        req.onerror = () => resolve([]);
      } catch (_) {
        resolve([]);
      }
    });
  }

  async function ensureVaultKey() {
    if (state.vaultCryptoKey) return state.vaultCryptoKey;
    if (!window.crypto || !window.crypto.subtle || !state.idb) return null;
    try {
      const existing = await idbGet("vault", "aes_wrapping_key");
      if (existing) {
        state.vaultCryptoKey = existing;
        return existing;
      }
      // P2-37: `extractable = false` prevents XSS from exporting the wrapping key!
      const generated = await crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
      );
      await idbPut("vault", generated, "aes_wrapping_key");
      state.vaultCryptoKey = generated;
      return generated;
    } catch (_) {
      return null;
    }
  }

  async function persistSealedIdentity(seedHex, transferPhrase) {
    const payloadJson = JSON.stringify({ seedHex, transferPhrase });
    const key = await ensureVaultKey();
    if (key && state.idb) {
      try {
        const iv = new Uint8Array(12);
        crypto.getRandomValues(iv);
        const ct = await crypto.subtle.encrypt(
          { name: "AES-GCM", iv },
          key,
          new TextEncoder().encode(payloadJson)
        );
        await idbPut("vault", { wrapped: true, iv, ct: new Uint8Array(ct) }, "identity_record");
        try {
          localStorage.removeItem(LEGACY_DEVICE_SEED_KEY);
          localStorage.removeItem(LEGACY_TRANSFER_PHRASE_KEY);
        } catch (_) {}
        return;
      } catch (_) {}
    }
    if (state.idb) {
      await idbPut("vault", { wrapped: false, seedHex, transferPhrase }, "identity_record");
      try {
        localStorage.removeItem(LEGACY_DEVICE_SEED_KEY);
        localStorage.removeItem(LEGACY_TRANSFER_PHRASE_KEY);
      } catch (_) {}
    }
  }

  async function loadSealedIdentity() {
    if (state.idb) {
      const rec = await idbGet("vault", "identity_record");
      if (rec) {
        if (rec.wrapped) {
          const key = await ensureVaultKey();
          if (key) {
            try {
              const pt = await crypto.subtle.decrypt(
                { name: "AES-GCM", iv: rec.iv },
                key,
                rec.ct
              );
              return JSON.parse(new TextDecoder().decode(pt));
            } catch (_) {
              // Fail closed rather than silently rotating identity if vault decryption fails
              return null;
            }
          }
        } else if (rec.seedHex && rec.seedHex.length === 64) {
          return { seedHex: rec.seedHex, transferPhrase: rec.transferPhrase || "" };
        }
      }
    }
    // One-time migration from legacy v2 localStorage if present
    try {
      const legacySeed = localStorage.getItem(LEGACY_DEVICE_SEED_KEY);
      const legacyPhrase = localStorage.getItem(LEGACY_TRANSFER_PHRASE_KEY);
      if (legacySeed && legacySeed.length === 64) {
        await persistSealedIdentity(legacySeed, legacyPhrase || "");
        return { seedHex: legacySeed, transferPhrase: legacyPhrase || "" };
      }
    } catch (_) {}
    return null;
  }

  async function enqueuePersistentOutbox(id, payloadObj) {
    await idbPut("outbox", {
      id: String(id),
      payloadObj,
      createdAtMs: Date.now(),
    });
  }

  async function removePersistentOutbox(id) {
    await idbDelete("outbox", String(id));
  }

  async function flushPersistentOutbox() {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
    const queued = await idbGetAll("outbox");
    queued.sort((a, b) => (a.createdAtMs || 0) - (b.createdAtMs || 0));
    for (const entry of queued) {
      // Expire stale >24h browser outbox items
      if (Date.now() - (entry.createdAtMs || 0) > 86400000) {
        await removePersistentOutbox(entry.id);
        continue;
      }
      if (entry.payloadObj) {
        state.ws.send(JSON.stringify(entry.payloadObj));
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Settings & Accessibility
  // ---------------------------------------------------------------------------

  function loadSettings() {
    try {
      const raw = localStorage.getItem(SETTINGS_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        state.settings = { ...defaultSettings, ...parsed };
        state.hasStoredSettings = true;
      }
      const savedSms = localStorage.getItem(USER_SMS_CONTACTS_KEY);
      if (savedSms) {
        const arr = JSON.parse(savedSms);
        if (Array.isArray(arr)) {
          state.userSmsContacts = arr.slice(0, 16);
        }
      }
    } catch (_) {}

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

  function saveUserSmsContacts() {
    try {
      localStorage.setItem(USER_SMS_CONTACTS_KEY, JSON.stringify(state.userSmsContacts));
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
    const hasRadioLink = state.demoMode || state.rfLinkAttached || state.wormholeConnected;
    const linkSummary = !connected
      ? "Disconnected (Outbox Active)"
      : hasRadioLink
      ? "Relay RF Active"
      : "Gateway Connected (No RF Radio Attached)";
    const smsSummary = state.smsProviderReady
      ? `Starlink SMS (${state.smsQuotaRemaining}/hr)`
      : "SMS Uplink Off";

    document.getElementById("plain-connection-status").textContent = s.seniorMode
      ? connected && hasRadioLink
        ? "✓ Connected to Neighborhood Radio — Working while cell towers are down"
        : connected
        ? "⚠ Gateway Connected — Waiting for 915 MHz Radio Link (Saving Messages Safely)"
        : "Reconnecting to Local Emergency Radio (Messages Saved Safely)..."
      : `${linkSummary} • ${state.activeRepeaters} Nearby Nodes • ${state.channelUtilPct}% Airtime • ${smsSummary}`;

    const nameInput = document.getElementById("household-name");
    if (nameInput && !nameInput.value && s.displayName && s.displayName !== "Household Node") {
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
      const byteVal = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
      if (Number.isNaN(byteVal)) return new Uint8Array(0);
      out[i] = byteVal;
    }
    return out;
  }

  function allocWrite(bytes) {
    const ptr = state.wasm.wasm_alloc(Math.max(bytes.length, 1));
    if (bytes.length > 0) {
      new Uint8Array(state.mem.buffer, ptr, bytes.length).set(bytes);
    }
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
    while (el.childNodes.length > 80) {
      el.removeChild(el.lastChild);
    }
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
          // Euclidean 0.01-deg (~1.1 km) coarsening matching `mesh_core::wire::coarsen_coord_e6` (`§4 #5`)
          const latRaw = Math.round(pos.coords.latitude * 1e6);
          const lonRaw = Math.round(pos.coords.longitude * 1e6);
          state.cachedGeo = {
            latE6: Math.round(latRaw / 10000) * 10000,
            lonE6: Math.round(lonRaw / 10000) * 10000,
          };
        },
        () => {},
        { enableHighAccuracy: false, timeout: 4000, maximumAge: 300000 }
      );
    } catch (_) {}
  }

  async function initWasm() {
    state.idb = await openPortalDb();
    const resp = await fetch("/mesh_wasm.wasm");
    const bytes = await resp.arrayBuffer();
    const { instance } = await WebAssembly.instantiate(bytes, {});
    state.wasm = instance.exports;
    state.mem = state.wasm.memory;
    state.defaultPowBits = state.wasm.wasm_default_pow_bits();
    state.wireHeaderLen = state.wasm.wasm_wire_header_len();

    // P2-11: Load pinned production trust root & gateway bulletin signer if previously pinned
    try {
      const pinnedRootHex = localStorage.getItem(PINNED_TRUST_ROOT_KEY);
      if (pinnedRootHex && pinnedRootHex.length === 64) {
        state.pinnedTrustRootEdPub = hexToBytes(pinnedRootHex);
      }
      const pinnedGwHex = localStorage.getItem(PINNED_GATEWAY_KEY);
      if (pinnedGwHex && pinnedGwHex.length === 64) {
        state.pinnedGatewayEdPub = hexToBytes(pinnedGwHex);
      }
    } catch (_) {}

    const sealed = await loadSealedIdentity();
    if (sealed && sealed.seedHex && sealed.seedHex.length === 64) {
      state.transferPhrase = sealed.transferPhrase || "(Restored 256-bit hardware seed)";
      applySeed32InMemory(hexToBytes(sealed.seedHex));
    } else {
      // Derive initial identity directly from a fresh 96-bit 12-word phrase via Balloon-32KiB (`P2-33`:
      // phrase and `seed32` ALWAYS correspond 1:1 so restoring the displayed phrase recovers the exact identity!)
      const ent12 = new Uint8Array(12);
      crypto.getRandomValues(ent12);
      const entPtr = allocWrite(ent12);
      const outPtr = state.wasm.wasm_alloc(160);
      const len = state.wasm.wasm_encode_transfer_phrase(entPtr, outPtr, 160);
      const freshPhrase = new TextDecoder().decode(readSlice(outPtr, len));
      state.wasm.wasm_free(entPtr, 12);
      state.wasm.wasm_free(outPtr, 160);
      await applyTransferPhrase(freshPhrase);
    }
    document.getElementById("quick-seed-display").textContent = state.transferPhrase;

    const ua = navigator.userAgent || "";
    if (ua.includes("CaptiveNetworkSupport")) {
      document.getElementById("ios-safari-handoff").classList.remove("hidden");
    }

    logWire(
      `WASM Wire v2 engine ready (${(bytes.byteLength / 1024).toFixed(1)} KB, ${state.wireHeaderLen}B hdr, ${state.defaultPowBits}-bit PoW) -> Dest ${state.destHex.slice(0, 16)}...`
    );
  }

  function applySeed32InMemory(seedBytes) {
    const seedPtr = allocWrite(seedBytes);
    const dstPtr = state.wasm.wasm_alloc(16);
    const edPtr = state.wasm.wasm_alloc(32);
    const xPtr = state.wasm.wasm_alloc(32);

    if (state.wasm.wasm_identity_from_seed(seedPtr, dstPtr, edPtr, xPtr) === 0) {
      state.seed32 = new Uint8Array(seedBytes);
      state.destHex = bytesToHex(readSlice(dstPtr, 16));
      state.edPub = readSlice(edPtr, 32);
      state.xPub = readSlice(xPtr, 32);
    }
    state.wasm.wasm_free(seedPtr, 32);
    state.wasm.wasm_free(dstPtr, 16);
    state.wasm.wasm_free(edPtr, 32);
    state.wasm.wasm_free(xPtr, 32);
  }

  async function applyTransferPhrase(phrase) {
    const cleanPhrase = phrase.trim();
    const enc = new TextEncoder().encode(cleanPhrase);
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
      state.transferPhrase = cleanPhrase;
      state.seed32 = readSlice(seedPtr, 32);
      state.destHex = bytesToHex(readSlice(dstPtr, 16));
      state.edPub = readSlice(edPtr, 32);
      state.xPub = readSlice(xPtr, 32);
      document.getElementById("quick-seed-display").textContent = state.transferPhrase;
      await persistSealedIdentity(bytesToHex(state.seed32), state.transferPhrase);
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

  function mineSmsPowInWasm(transcript) {
    const msgBytes = new TextEncoder().encode(transcript);
    const msgPtr = allocWrite(msgBytes);
    const nonce =
      state.wasm.wasm_mine_sms_pow(msgPtr, msgBytes.length, state.defaultPowBits) >>> 0;
    state.wasm.wasm_free(msgPtr, Math.max(msgBytes.length, 1));
    return nonce;
  }

  /// P2-11: Verifies offline `PhoneAttestationCert v2` against locally computed browser day AND locks
  /// the contact's `ed25519Hex` & `x25519Hex` strictly to the certificate's certified subject keys!
  function verifyPhoneCertInWasm(peer, phoneInput) {
    const rootKey = activeTrustRoot();
    if (!peer.certHex || !rootKey) return null;
    const certBytes = hexToBytes(peer.certHex);
    if (certBytes.length !== state.wasm.wasm_phone_cert_len()) return null;

    const rootPtr = allocWrite(rootKey);
    const certPtr = allocWrite(certBytes);
    const phoneBytes = new TextEncoder().encode(phoneInput || "");
    const phonePtr = allocWrite(phoneBytes);
    const outDestPtr = state.wasm.wasm_alloc(16);
    const outEdPtr = state.wasm.wasm_alloc(32);
    const outXPtr = state.wasm.wasm_alloc(32);

    const rc = state.wasm.wasm_verify_phone_cert(
      rootPtr,
      certPtr,
      certBytes.length,
      phoneBytes.length > 0 ? phonePtr : 0,
      phoneBytes.length,
      currentBrowserDay(),
      outDestPtr,
      outEdPtr,
      outXPtr
    );
    const matchedDest = bytesToHex(readSlice(outDestPtr, 16));
    const certifiedEdHex = bytesToHex(readSlice(outEdPtr, 32));
    const certifiedXHex = bytesToHex(readSlice(outXPtr, 32));

    state.wasm.wasm_free(rootPtr, 32);
    state.wasm.wasm_free(certPtr, certBytes.length);
    state.wasm.wasm_free(phonePtr, Math.max(phoneBytes.length, 1));
    state.wasm.wasm_free(outDestPtr, 16);
    state.wasm.wasm_free(outEdPtr, 32);
    state.wasm.wasm_free(outXPtr, 32);

    if (rc !== 0 || matchedDest !== (peer.destHex || "").toLowerCase()) {
      return null;
    }
    // Reject relay MITM if relay advertised a different X25519 key than the signed certificate (`P2-11`)!
    if (peer.x25519Hex && peer.x25519Hex.toLowerCase() !== certifiedXHex) {
      logWire(`SECURITY ALERT: Relay advertised mismatched X25519 key for ${peer.alias} — rejected!`);
      return null;
    }
    return { destHex: matchedDest, ed25519Hex: certifiedEdHex, x25519Hex: certifiedXHex };
  }

  /// P2-22: Verifies `SignedBulletin v2` in WASM and returns ONLY the authenticated UTF-8 text from the signed payload!
  function verifyAndExtractBulletinText(b) {
    const gwKey = activeGatewayKey();
    if (!b || !b.signedPayloadHex || !gwKey) return null;
    const payBytes = hexToBytes(b.signedPayloadHex);
    if (payBytes.length === 0) return null;

    const gwPtr = allocWrite(gwKey);
    const payPtr = allocWrite(payBytes);
    const outTextPtr = state.wasm.wasm_alloc(512);
    const nowS = Math.floor(Date.now() / 1000) >>> 0;

    const textLen = state.wasm.wasm_verify_bulletin(
      gwPtr,
      payPtr,
      payBytes.length,
      nowS,
      outTextPtr,
      512
    );
    let verifiedText = null;
    if (textLen > 0) {
      verifiedText = new TextDecoder().decode(readSlice(outTextPtr, textLen));
    }
    state.wasm.wasm_free(gwPtr, 32);
    state.wasm.wasm_free(payPtr, payBytes.length);
    state.wasm.wasm_free(outTextPtr, 512);
    return verifiedText;
  }

  /// P2-12: Cryptographically verifies a 148-byte `DeliveryAckReceipt` against our stored outbound `WireFrame`!
  function verifyDeliveryAckInWasm(receiptHex, expectedDestHex, expectedPacketId, storedWireHex) {
    const recBytes = hexToBytes(receiptHex);
    const destBytes = hexToBytes(expectedDestHex);
    const wireBytes = hexToBytes(storedWireHex);
    if (recBytes.length !== 148 || destBytes.length !== 16 || wireBytes.length < state.wireHeaderLen) {
      return false;
    }
    const recPtr = allocWrite(recBytes);
    const destPtr = allocWrite(destBytes);
    const wirePtr = allocWrite(wireBytes);
    const rc = state.wasm.wasm_verify_delivery_ack(
      recPtr,
      recBytes.length,
      destPtr,
      expectedPacketId >>> 0,
      wirePtr,
      wireBytes.length
    );
    state.wasm.wasm_free(recPtr, recBytes.length);
    state.wasm.wasm_free(destPtr, 16);
    state.wasm.wasm_free(wirePtr, wireBytes.length);
    return rc === 0;
  }

  function renderPeers() {
    const list = document.getElementById("contact-list");
    if (!list) return;
    list.innerHTML = "";

    if (state.peers.length === 0) {
      list.innerHTML = `<div style="color:var(--muted);font-size:0.86rem;padding:6px 2px;">No nearby mesh peers discovered yet. Add an out-of-area SMS phone number above or wait for 915 MHz peer announces.</div>`;
      return;
    }

    const senior = state.settings.seniorMode;
    state.peers.forEach((p) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "contact-btn" + (p.destHex === state.selectedPeerId ? " active" : "");
      const verified = Boolean(p.locallyVerified);
      const badgeLabel = p.isOutOfTownSms
        ? state.smsProviderReady
          ? `✓ SMS (${state.smsQuotaRemaining}/hr)`
          : "SMS Uplink Off"
        : verified
        ? "✓ Verified Cert"
        : "Unverified";

      let subLine;
      if (senior) {
        subLine = p.isOutOfTownSms
          ? state.smsProviderReady
            ? `Routes via neighborhood satellite (${state.smsQuotaRemaining} left)`
            : "No satellite SMS provider attached on this relay"
          : verified
          ? "Verified contact on neighborhood radio"
          : "Nearby radio peer — confirm identity first";
      } else {
        subLine = p.isOutOfTownSms
          ? `${p.smsPhone} • Starlink 2-Way SMS (${state.smsQuotaRemaining}/3 left)`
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
    if (!peer) {
      document.getElementById("active-chat-title").textContent = "No Contact Selected";
      renderMessages();
      return;
    }

    const senior = state.settings.seniorMode;
    document.getElementById("active-chat-title").textContent = senior
      ? `Messages with ${peer.alias}`
      : peer.alias;
    const banner = document.getElementById("active-trust-banner");
    const verified = Boolean(peer.locallyVerified);

    if (peer.isOutOfTownSms) {
      banner.className = state.smsProviderReady ? "plain-banner-ok" : "plain-banner-warn";
      banner.textContent = state.smsProviderReady
        ? `✓ Starlink 2-Way SMS Relay (${peer.smsPhone}) — Ed25519 + ${state.defaultPowBits}-bit PoW authenticated (${state.smsQuotaRemaining}/3 remaining this hour).`
        : `⚠ No Carrier SMS Uplink Configured on Gateway — Direct mesh messages work, out-of-area SMS unavailable.`;
    } else if (verified) {
      banner.className = "plain-banner-ok";
      banner.textContent = senior
        ? "✓ Verified Contact — End-to-end encrypted; saved safely if their phone is temporarily off."
        : `✓ Verified Offline Cert — Hedged Dual-X25519 AEAD + ${state.defaultPowBits}-bit Micro-PoW + DTN custody.`;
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
      ? ["1. Saved on Browser", "2. Transmitted to Radio", "3. Delivered (Signed ACK)"]
      : ["1. Saved in Outbox", "2. Dispatched to 915 MHz RF", "3. Delivered (Verified Ed25519 ACK)"];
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

  /// P2-22: Renders ONLY bulletins whose `SignedBulletin v2` signature & expiry pass inside `mesh_wasm.wasm`,
  /// displaying strictly the authenticated UTF-8 bytes extracted from the signed payload!
  function renderBulletins(rawBulletins) {
    const el = document.getElementById("bulletin-list");
    if (!el) return;
    el.innerHTML = "";
    const verifiedList = [];

    (Array.isArray(rawBulletins) ? rawBulletins : []).forEach((b) => {
      const verifiedText = verifyAndExtractBulletinText(b);
      if (!verifiedText) return;
      const issuedLabel = b.issuedAt ? String(b.issuedAt).slice(0, 24) : "SIGNED";
      verifiedList.push({ issuedAt: issuedLabel, verifiedText });

      const div = document.createElement("div");
      div.className = "bulletin-card";
      div.innerHTML = `
        <div style="font-weight:800;font-size:0.88rem;">✓ Ed25519 Verified Official Feed (${escapeHtml(issuedLabel)})</div>
        <div style="margin-top:3px;font-size:0.86rem;">${escapeHtml(verifiedText)}</div>
      `;
      el.appendChild(div);
    });

    state.verifiedBulletins = verifiedList;
    if (verifiedList.length === 0) {
      el.innerHTML = `<div style="color:var(--muted);font-size:0.85rem;">No Ed25519-verified hazard bulletins active.</div>`;
    }
  }

  async function sendToSelectedPeer(text) {
    const peer = state.peers.find((p) => p.destHex === state.selectedPeerId);
    if (!peer) return;

    if (peer.isOutOfTownSms) {
      const who = document.getElementById("household-name").value.trim() || "Household";
      const cleanPhone = (peer.smsPhone || "").trim();
      const smsBody = `${who}: ${text}`.replace(/`/g, "'").slice(0, 118).trim();
      const nowS = Math.floor(Date.now() / 1000);
      const phoneByteLen = new TextEncoder().encode(cleanPhone).length;
      const bodyByteLen = new TextEncoder().encode(smsBody).length;
      // P2-L9 & P2-19: Canonical length-prefixed `cellfall.sms.v3` transcript + 16-bit Micro-PoW!
      const transcript = `cellfall.sms.v3:${state.destHex}:${nowS}:${phoneByteLen}:${cleanPhone}:${bodyByteLen}:${smsBody}`;
      const powNonce = mineSmsPowInWasm(transcript);
      const sigHex = signEd25519Utf8(transcript);

      const wsOpen = state.ws && state.ws.readyState === WebSocket.OPEN;
      state.messages.push({
        peerHex: peer.destHex,
        direction: "out",
        isBroadcast: false,
        isSos: false,
        deliveryStep: 1,
        text,
        plainStatus: wsOpen
          ? "Submitting Ed25519 + 16-bit PoW Starlink SMS request to gateway..."
          : "⚠ NOT SENT — Gateway WebSocket disconnected (reconnect to send carrier SMS).",
      });
      renderMessages();
      sendWs({
        type: "tx_sms_relay",
        senderDestHex: state.destHex,
        senderEd25519Hex: bytesToHex(state.edPub),
        senderX25519Hex: bytesToHex(state.xPub),
        toPhone: cleanPhone,
        body: smsBody,
        timestampS: nowS,
        powNonce,
        signatureHex: sigHex,
      });
      return;
    }

    const verified = Boolean(peer.locallyVerified);
    const qos = verified ? 1 : 2;
    // P2-38: ALWAYS attach full 16-bit header-bound Micro-PoW on all outbound unicast frames so transit repeaters
    // that do not yet hold out-of-band contact certificates admit verified P1 frames across multi-hop RF!
    const powBits = state.defaultPowBits;

    const ephem = new Uint8Array(32);
    crypto.getRandomValues(ephem);
    const nonceSalt = randomU32();
    const ptBytes = new TextEncoder().encode(text);

    const seedPtr = allocWrite(state.seed32);
    const dstPtr = allocWrite(hexToBytes(peer.destHex));
    const rxXPtr = allocWrite(hexToBytes(peer.x25519Hex));
    const ephemPtr = allocWrite(ephem);
    const ptPtr = allocWrite(ptBytes);
    const outPtr = state.wasm.wasm_alloc(512);
    const outPktIdPtr = state.wasm.wasm_alloc(4);

    const t0 = performance.now();
    const frameLen = state.wasm.wasm_seal_unicast_frame(
      seedPtr,
      dstPtr,
      rxXPtr,
      ephemPtr,
      qos,
      powBits,
      nonceSalt,
      ptPtr,
      ptBytes.length,
      outPtr,
      512,
      outPktIdPtr
    );
    const elapsedMs = (performance.now() - t0).toFixed(1);
    const wireBytes = readSlice(outPtr, Math.max(frameLen, 0));
    const pktIdBytes = readSlice(outPktIdPtr, 4);
    const pktId =
      (pktIdBytes[0] |
        (pktIdBytes[1] << 8) |
        (pktIdBytes[2] << 16) |
        (pktIdBytes[3] << 24)) >>>
      0;

    state.wasm.wasm_free(seedPtr, 32);
    state.wasm.wasm_free(dstPtr, 16);
    state.wasm.wasm_free(rxXPtr, 32);
    state.wasm.wasm_free(ephemPtr, 32);
    state.wasm.wasm_free(ptPtr, Math.max(ptBytes.length, 1));
    state.wasm.wasm_free(outPtr, 512);
    state.wasm.wasm_free(outPktIdPtr, 4);

    if (frameLen <= 0) return;

    const wireHex = bytesToHex(wireBytes);
    logWire(
      `TX UNICAST v2 ${frameLen}B (pid=#${pktId}, ${state.wireHeaderLen}B hdr + ${frameLen - state.wireHeaderLen}B AEAD+${powBits}b-PoW, ${elapsedMs}ms)`
    );

    const wsPayload = {
      type: "tx_wire_frame",
      recipientHex: peer.destHex,
      senderX25519Hex: bytesToHex(state.xPub),
      wireHex,
    };
    await enqueuePersistentOutbox(`dm_${pktId}`, wsPayload);

    const wsOpen = state.ws && state.ws.readyState === WebSocket.OPEN;
    state.messages.push({
      packetId: pktId,
      wireHex,
      peerHex: peer.destHex,
      direction: "out",
      isBroadcast: false,
      isSos: false,
      deliveryStep: 1,
      text,
      plainStatus: wsOpen
        ? `Saved in IndexedDB outbox & dispatching to relay toward ${peer.alias}...`
        : `Saved in persistent IndexedDB outbox — will transmit automatically when relay reconnects.`,
    });
    renderMessages();
    sendWs(wsPayload);
  }

  async function sendSosTriage(code, plainHeadline, isUrgentAlert) {
    refreshBrowserGeolocation();
    const who = document.getElementById("household-name").value.trim() || "Citizen";
    const geoTag = state.cachedGeo ? "coarse ~1.1km GPS attached" : "no GPS fix";
    const note = `${who}: ${plainHeadline}`;
    const noteBytes = new TextEncoder().encode(note);

    const seedPtr = allocWrite(state.seed32);
    const notePtr = allocWrite(noteBytes);
    const outPtr = state.wasm.wasm_alloc(300);
    const nowS = Math.floor(Date.now() / 1000) >>> 0;
    const nonceSalt = randomU32();
    const latE6 = state.cachedGeo ? state.cachedGeo.latE6 : 0;
    const lonE6 = state.cachedGeo ? state.cachedGeo.lonE6 : 0;

    const frameLen = state.wasm.wasm_build_sos_triage_frame(
      seedPtr,
      code,
      latE6,
      lonE6,
      nowS,
      nonceSalt,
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
      // Extract packet_id from Wire v2 header bytes 8..12 (little-endian)
      const pktId =
        (wireBytes[8] |
          (wireBytes[9] << 8) |
          (wireBytes[10] << 16) |
          (wireBytes[11] << 24)) >>>
        0;
      logWire(
        `TX SIGNED P0_SOS v2 ${frameLen}B (pid=#${pktId}, ${state.defaultPowBits}b PoW, ${geoTag})`
      );
      const wsPayload = { type: "tx_sos_frame", triageLabel: plainHeadline, note, wireHex };
      await enqueuePersistentOutbox(`sos_${pktId}`, wsPayload);

      const wsOpen = state.ws && state.ws.readyState === WebSocket.OPEN;
      state.messages.push({
        packetId: pktId,
        peerHex: null,
        direction: "out",
        isBroadcast: true,
        isSos: !isUrgentAlert,
        isSosAlert: Boolean(isUrgentAlert),
        text: isUrgentAlert ? `EMERGENCY ALERT: "${note}"` : `CHECK-IN: "${note}"`,
        plainStatus: wsOpen
          ? `Saved in outbox & submitting signed P0 broadcast (${geoTag}) to 915 MHz relay...`
          : `Saved in persistent IndexedDB outbox — waiting for 915 MHz relay connection (${geoTag}).`,
      });
      renderMessages();
      sendWs(wsPayload);
    }
  }

  function decryptIncomingFrame(msg) {
    const wireBytes = hexToBytes(msg.wireHex);
    const senderDestHex = (msg.senderDestHex || "").toLowerCase();
    // P2-11: Always prefer pinned X25519 key for known `senderDestHex` over untrusted WS JSON `senderX25519Hex`!
    const pinned = state.pinnedPeerKeys.get(senderDestHex);
    const resolvedXHex = pinned ? pinned.x25519Hex : msg.senderX25519Hex || "";
    const senderX = hexToBytes(resolvedXHex);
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
      // NOTE (P2-12): Receiving an inbound message NEVER auto-marks prior outbound messages as delivered!
      logWire(`RX E2EE UNICAST v2 ${wireBytes.length}B from ${msg.senderAlias} -> AEAD Verified`);
      state.messages.push({
        peerHex: senderDestHex,
        direction: "in",
        isBroadcast: false,
        isSos: false,
        text: plaintext,
        plainStatus: `Decrypted from ${msg.senderAlias} (${msg.hops} hops)`,
      });
      renderMessages();
    }
  }

  function scheduleWsReconnect() {
    if (state.wsReconnectTimer) return;
    const waitMs = state.wsReconnectMs;
    state.wsReconnectMs = Math.min(state.wsReconnectMs * 2, 30000);
    state.wsReconnectTimer = setTimeout(() => {
      state.wsReconnectTimer = null;
      connectWs();
    }, waitMs);
  }

  function buildCombinedPeerList(verifiedMeshPeers) {
    const smsEntries = state.userSmsContacts.map((c) => ({
      destHex: `sms_${c.phone}`,
      alias: c.label || `SMS: ${c.phone}`,
      isOutOfTownSms: true,
      smsPhone: c.phone,
      locallyVerified: true,
    }));
    if (state.demoMode && smsEntries.length === 0) {
      smsEntries.push({
        destHex: "sms_demo_family",
        alias: "[DEMO] Out-of-Area Family (Starlink SMS)",
        isOutOfTownSms: true,
        smsPhone: "+15035550142",
        locallyVerified: true,
      });
    }
    return [...verifiedMeshPeers, ...smsEntries];
  }

  function connectWs() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    let ws;
    try {
      ws = new WebSocket(`${proto}//${location.host}/ws`);
    } catch (_) {
      scheduleWsReconnect();
      return;
    }
    state.ws = ws;

    ws.addEventListener("open", () => {
      state.wsReconnectMs = 1500;
      applySettingsToDom();
      sendWs({
        type: "register_portal_client",
        destHex: state.destHex,
        ed25519Hex: bytesToHex(state.edPub),
        x25519Hex: bytesToHex(state.xPub),
      });
      flushPersistentOutbox();
    });

    ws.addEventListener("close", () => {
      applySettingsToDom();
      scheduleWsReconnect();
    });

    ws.addEventListener("error", () => {
      try {
        ws.close();
      } catch (_) {}
    });

    ws.addEventListener("message", async (ev) => {
      let data;
      try {
        data = JSON.parse(ev.data);
      } catch (_) {
        return;
      }

      if (data.type === "mesh_state") {
        state.demoMode = Boolean(data.demoMode);
        state.rfLinkAttached = Boolean(data.rfLinkAttached);
        state.wormholeConnected = Boolean(data.wormholeConnected);
        state.smsProviderReady = Boolean(data.smsProviderReady);

        // P2-11: Pin Trust Root & Gateway Bulletin Key On First Non-Demo Use;
        // NEVER let `demoMode: true` overwrite an existing pinned production key!
        if (data.trustRootEd25519Hex && data.trustRootEd25519Hex.length === 64) {
          if (state.demoMode) {
            state.ephemeralDemoTrustRootEdPub = hexToBytes(data.trustRootEd25519Hex);
          } else if (!state.pinnedTrustRootEdPub) {
            state.pinnedTrustRootEdPub = hexToBytes(data.trustRootEd25519Hex);
            try {
              localStorage.setItem(PINNED_TRUST_ROOT_KEY, data.trustRootEd25519Hex);
            } catch (_) {}
          }
        }
        if (data.gatewayEd25519Hex && data.gatewayEd25519Hex.length === 64) {
          if (state.demoMode) {
            state.ephemeralDemoGatewayEdPub = hexToBytes(data.gatewayEd25519Hex);
          } else if (!state.pinnedGatewayEdPub) {
            state.pinnedGatewayEdPub = hexToBytes(data.gatewayEd25519Hex);
            try {
              localStorage.setItem(PINNED_GATEWAY_KEY, data.gatewayEd25519Hex);
            } catch (_) {}
          }
        }

        state.channelUtilPct = data.channelUtilPct ?? 0;
        state.batteryVolts = typeof data.batteryVolts === "string" ? data.batteryVolts : null;
        state.activeRepeaters = data.activeRepeaters ?? 0;

        if (data.defaultSeniorMode === true && !state.hasStoredSettings) {
          activateSeniorPreset(true, false);
        }

        // P2-11: Verify PhoneAttestationCert in WASM, lock contact strictly to certified `x25519Hex`,
        // and refuse unauthenticated key replacement for any already-known `destHex`!
        const incomingPeers = Array.isArray(data.peers) ? data.peers : [];
        const verifiedPeers = [];
        for (const rawPeer of incomingPeers) {
          const destHex = (rawPeer.destHex || "").toLowerCase();
          if (destHex.length !== 32) continue;
          const certMatch = rawPeer.certHex
            ? verifyPhoneCertInWasm({ ...rawPeer, destHex }, rawPeer.phoneHint || "")
            : null;
          const existingPin = state.pinnedPeerKeys.get(destHex);

          if (certMatch) {
            state.pinnedPeerKeys.set(destHex, {
              x25519Hex: certMatch.x25519Hex,
              ed25519Hex: certMatch.ed25519Hex,
              verified: true,
            });
            verifiedPeers.push({
              ...rawPeer,
              destHex,
              ed25519Hex: certMatch.ed25519Hex,
              x25519Hex: certMatch.x25519Hex,
              locallyVerified: true,
            });
          } else if (existingPin) {
            // Never allow unauthenticated relay JSON to mutate an already-pinned peer's public keys!
            verifiedPeers.push({
              ...rawPeer,
              destHex,
              ed25519Hex: existingPin.ed25519Hex,
              x25519Hex: existingPin.x25519Hex,
              locallyVerified: existingPin.verified,
            });
          } else if ((rawPeer.x25519Hex || "").length === 64) {
            const cleanX = rawPeer.x25519Hex.toLowerCase();
            const cleanEd = (rawPeer.ed25519Hex || "").toLowerCase();
            state.pinnedPeerKeys.set(destHex, {
              x25519Hex: cleanX,
              ed25519Hex: cleanEd,
              verified: false,
            });
            verifiedPeers.push({
              ...rawPeer,
              destHex,
              ed25519Hex: cleanEd,
              x25519Hex: cleanX,
              locallyVerified: false,
            });
          }
        }

        state.peers = buildCombinedPeerList(verifiedPeers);

        const battStr = state.batteryVolts ? `${state.batteryVolts}V` : "No RF Telemetry";
        document.getElementById("op-telemetry-summary").textContent =
          `WASM Wire v2: ACTIVE • RF Util: ${state.channelUtilPct}% • Radio: ${battStr} (${state.activeRepeaters} peers)`;
        renderBulletins(data.bulletins || []);
        applySettingsToDom();
        if (!state.selectedPeerId && state.peers.length > 0) {
          selectPeer(state.peers[0].destHex);
        }
      } else if (data.type === "relay_unavailable") {
        // P2-04 & P2-13: Honest failure notification when gateway has no RF radio or WAN wormhole attached!
        for (let i = state.messages.length - 1; i >= 0; i--) {
          const m = state.messages[i];
          if (m.direction === "out" && (m.packetId === data.packetId || (data.isBroadcast && m.isBroadcast))) {
            m.deliveryStep = 1;
            m.plainStatus = `⚠ NOT TRANSMITTED — ${data.reason} (held in browser IndexedDB outbox).`;
            break;
          }
        }
        renderMessages();
        logWire(`RELAY UNAVAILABLE: ${data.reason}`);
      } else if (data.type === "rf_tx_queued") {
        if (data.isBroadcast) {
          if (typeof data.packetId === "number") {
            await removePersistentOutbox(`sos_${data.packetId}`);
          }
          for (let i = state.messages.length - 1; i >= 0; i--) {
            if (
              state.messages[i].isBroadcast &&
              state.messages[i].direction === "out" &&
              (!data.packetId || state.messages[i].packetId === data.packetId)
            ) {
              state.messages[i].plainStatus =
                `✓ Transmitted on 915 MHz RF (ToA ${data.toaMs} ms — unacknowledged broadcast).`;
              break;
            }
          }
        } else {
          for (let i = state.messages.length - 1; i >= 0; i--) {
            const m = state.messages[i];
            if (m.direction === "out" && m.packetId === data.packetId) {
              m.deliveryStep = Math.max(m.deliveryStep || 1, 2);
              m.plainStatus =
                `✓ Dispatched to 915 MHz relay (ToA ${data.toaMs} ms) — awaiting Ed25519-signed recipient ACK...`;
              break;
            }
          }
        }
        renderMessages();
      } else if (data.type === "rx_wire_frame") {
        decryptIncomingFrame(data);
      } else if (data.type === "delivery_ack") {
        // P2-12: Verify Ed25519 signature, DestinationId key binding, packetId, AND content_hash16 in WASM!
        const targetPktId = data.packetId >>> 0;
        const rcptHex = (data.recipientHex || "").toLowerCase();
        for (let i = state.messages.length - 1; i >= 0; i--) {
          const m = state.messages[i];
          if (
            m.direction === "out" &&
            !m.isBroadcast &&
            m.packetId === targetPktId &&
            m.peerHex === rcptHex &&
            m.wireHex
          ) {
            if (verifyDeliveryAckInWasm(data.receiptHex || "", rcptHex, targetPktId, m.wireHex)) {
              m.deliveryStep = 3;
              m.plainStatus = `✓✓ Delivered (${data.hops} hops — Ed25519 receipt & ciphertext hash verified in WASM)`;
              await removePersistentOutbox(`dm_${targetPktId}`);
              renderMessages();
              logWire(`VERIFIED ED25519 DELIVERY_ACK for pid=#${targetPktId} (${data.hops} hops)`);
            } else {
              logWire(`SECURITY ALERT: Rejected invalid/forged DeliveryAckReceipt for pid=#${targetPktId}`);
            }
            break;
          }
        }
      } else if (data.type === "sms_relay_result") {
        if (typeof data.quotaRemaining === "number") {
          state.smsQuotaRemaining = data.quotaRemaining;
        }
        renderPeers();
        for (let i = state.messages.length - 1; i >= 0; i--) {
          const m = state.messages[i];
          if (m.direction === "out" && String(m.peerHex || "").startsWith("sms_")) {
            m.deliveryStep = data.accepted ? 2 : 1;
            m.plainStatus = data.accepted ? `✓ ${data.message}` : `⚠ ${data.message}`;
            break;
          }
        }
        renderMessages();
        logWire(`STARLINK SMS RELAY: ${data.message}`);
      } else if (data.type === "inbound_sms_reply") {
        if ((data.destinationHex || "").toLowerCase() === state.destHex.toLowerCase()) {
          const smsPeer = state.peers.find((p) => p.isOutOfTownSms);
          state.messages.push({
            peerHex: smsPeer ? smsPeer.destHex : null,
            direction: "in",
            isBroadcast: !smsPeer,
            isSos: false,
            text: `[Inbound SMS Reply]: ${data.message}`,
            plainStatus: "Verified one-time 6-digit Starlink SMS reply",
          });
          renderMessages();
        }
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

  function addOutOfAreaSmsContact() {
    const inp = document.getElementById("sms-recipient-input");
    const rawPhone = (inp.value || "").trim();
    const digits = rawPhone.replace(/[^\d+]/g, "");
    if (digits.length < 10 || digits.length > 16) {
      alert("Enter a valid 10- to 15-digit recipient phone number (e.g. +15035550142).");
      return;
    }
    const normalized = digits.startsWith("+") ? digits : `+1${digits}`;
    if (!state.userSmsContacts.some((c) => c.phone === normalized)) {
      state.userSmsContacts.push({ phone: normalized, label: `Family SMS (${normalized})` });
      saveUserSmsContacts();
    }
    inp.value = "";
    const meshOnly = state.peers.filter((p) => !p.isOutOfTownSms);
    state.peers = buildCombinedPeerList(meshOnly);
    selectPeer(`sms_${normalized}`);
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

    document.getElementById("btn-add-sms-contact").addEventListener("click", addOutOfAreaSmsContact);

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
      // P2-22: Speak ONLY WASM-verified signed bulletin text!
      const text = state.verifiedBulletins.map((b) => b.verifiedText).join(" ... ");
      speakAloud(text || "No verified emergency bulletins yet.");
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
      let matchedPeer = null;
      let certOut = null;
      for (const p of state.peers) {
        if (p.isOutOfTownSms) continue;
        const res = verifyPhoneCertInWasm(p, phone);
        if (res) {
          matchedPeer = p;
          certOut = res;
          break;
        }
      }
      if (matchedPeer && certOut) {
        matchedPeer.locallyVerified = true;
        matchedPeer.ed25519Hex = certOut.ed25519Hex;
        matchedPeer.x25519Hex = certOut.x25519Hex;
        matchedPeer.phoneHint = phone;
        state.pinnedPeerKeys.set(matchedPeer.destHex, {
          x25519Hex: certOut.x25519Hex,
          ed25519Hex: certOut.ed25519Hex,
          verified: true,
        });
        statusEl.style.color = "var(--green)";
        statusEl.textContent = `✓ Verified salted Balloon-64KiB cert: ${phone} -> ${matchedPeer.alias}`;
        selectPeer(matchedPeer.destHex);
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

  document.addEventListener("DOMContentLoaded", async () => {
    loadSettings();
    bindUi();
    applySettingsToDom();
    refreshBrowserGeolocation();
    await initWasm();
    connectWs();
  });
})();
