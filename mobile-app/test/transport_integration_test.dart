import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:cellfall_mobile/mesh_ffi_bridge.dart';
import 'package:cellfall_mobile/mesh_transport.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

Future<void> _waitUntil(
  bool Function() predicate, {
  Duration timeout = const Duration(seconds: 4),
}) async {
  final deadline = DateTime.now().add(timeout);
  while (!predicate()) {
    if (DateTime.now().isAfter(deadline)) {
      fail('Timed out waiting for transport condition');
    }
    await Future<void>.delayed(const Duration(milliseconds: 25));
  }
}

/// H-8: a fresh 16-byte gateway `welcome` nonce as 32 lowercase hex characters.
String _randomNonceHex() {
  final rng = Random.secure();
  final sb = StringBuffer();
  for (int i = 0; i < 16; i++) {
    sb.write(rng.nextInt(256).toRadixString(16).padLeft(2, '0'));
  }
  return sb.toString();
}

Map<String, dynamic> _welcomeFrame(String nonceHex) => <String, dynamic>{
      'type': 'welcome',
      'authNonceHex': nonceHex,
      'regDomain': kWsRegistrationDomain,
    };

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test(
      'Live UDP 1400B mesh socket discovers Ed25519+SEAD peer, resists alias-spoof overwrite (F-03), and delivers Wire v2 DM & signed SOS (P2-34)',
      () async {
    final aliceBridge = CellFallMeshBridge();
    final bobBridge = CellFallMeshBridge();
    final malloryBridge = CellFallMeshBridge();
    final alice = MeshTransportController(
      bridge: aliceBridge,
      localAlias: 'Alice Pixel-9',
    );
    final bob = MeshTransportController(
      bridge: bobBridge,
      localAlias: 'Bob Galaxy-S25',
    );

    try {
      final alicePort = await alice.startUdpMesh(
        port: 0,
        bindAddress: InternetAddress.loopbackIPv4,
        enableBroadcast: false,
      );
      final bobPort = await bob.startUdpMesh(
        port: 0,
        bindAddress: InternetAddress.loopbackIPv4,
        enableBroadcast: false,
      );
      expect(alicePort, greaterThan(0));
      expect(bobPort, greaterThan(0));

      // NEW-MOB-5 & C-5: Flooding 140 explicit UDP candidates stays bounded at 128 endpoints with 0 authenticated
      // peers, and `broadcastTriage` BEFORE mutual Announce handshake honestly reports `"Queued SOS:"`!
      for (int i = 0; i < 140; i++) {
        alice.addExplicitUdpPeer(InternetAddress.loopbackIPv4, 40000 + i);
      }
      expect(alice.totalUdpEndpointCount, equals(MeshTransportController.maxUdpPeers));
      expect(alice.authenticatedUdpPeerCount, equals(0));
      expect(alice.activePhysicalLinkCount, equals(0));

      alice.addExplicitUdpPeer(InternetAddress.loopbackIPv4, bobPort);
      bob.addExplicitUdpPeer(InternetAddress.loopbackIPv4, alicePort);
      expect(alice.authenticatedUdpPeerCount, equals(0));
      expect(alice.activePhysicalLinkCount, equals(0));

      final preHandshakeSos = await alice.broadcastTriage(
        triageCode: 1,
        headline: 'Pre-handshake explicit candidate test',
      );
      expect(
        preHandshakeSos,
        startsWith('Queued SOS:'),
        reason: 'C-5: Unverified addExplicitUdpPeer candidate must never trigger Transmitted SOS!',
      );

      // 1. Mutual Ed25519 + SEAD-chained Announce discovery over live UDP sockets
      await alice.broadcastSignedAnnounce();
      await bob.broadcastSignedAnnounce();

      await _waitUntil(() =>
          bob.contacts.any((c) => c.alias == 'Alice Pixel-9') &&
          alice.contacts.any((c) => c.alias == 'Bob Galaxy-S25'));
      expect(alice.authenticatedUdpPeerCount, equals(1));
      expect(alice.activePhysicalLinkCount, equals(1));

      final aliceOnBob = bob.contacts.firstWhere(
          (c) => c.destHex == aliceBridge.localNode.destinationId);

      // F-03 Regression: Mallory broadcasts a signed Announce using Alice's exact display alias ("Alice Pixel-9")!
      // Bob MUST key contacts strictly by destHex and NEVER overwrite Alice's destHex or X25519 public key!
      final mallorySpoofAnn =
          malloryBridge.buildAnnounceHex(alias: 'Alice Pixel-9');
      bob.handleInboundWireHex(mallorySpoofAnn, transportLabel: 'UDP');

      final aliceAfterSpoof = bob.contacts.firstWhere(
          (c) => c.destHex == aliceBridge.localNode.destinationId);
      expect(
        aliceAfterSpoof.x25519Hex,
        equals(aliceBridge.localNode.x25519PubHex),
        reason: 'Alias collision must never overwrite existing contact key (F-03)',
      );
      expect(bob.contacts.length, equals(2));

      // 2. Wire v2 KCI-Signed DM (<= 52B single-frame + > 52B multi-chunk, H-10 & H-1) over live UDP
      await bob.sendDirectMessage(
        peer: aliceOnBob,
        rawText: 'Off-grid Wire v2 UDP 19150 high-BW link working!',
        seniorMode: false,
      );

      await _waitUntil(() => alice.messages.any((m) => m.contains(
          'Bob Galaxy-S25: Off-grid Wire v2 UDP 19150 high-BW link working!')));

      await bob.sendDirectMessage(
        peer: aliceOnBob,
        rawText:
            'Multi-chunk KCI-signed Wire v2 message split cleanly across 220B LoRa MTU frames!',
        seniorMode: false,
      );
      await _waitUntil(() =>
          alice.messages.any((m) => m.contains('Bob Galaxy-S25: [1/')) &&
          alice.messages.any((m) => m.contains('LoRa MTU frames!')));

      // 3. Signed P0 SOS Broadcast over live UDP (<= 25B single-packet signed LoRa note budget, P2-34)
      await alice.broadcastTriage(
        triageCode: 1,
        headline: 'Sprained ankle @ Ferry',
      );

      await _waitUntil(() =>
          bob.messages.any((m) => m.contains('Sprained ankle @ Ferry')));
    } finally {
      alice.dispose();
      bob.dispose();
      aliceBridge.dispose();
      bobBridge.dispose();
      malloryBridge.dispose();
    }
  });

  test(
      'Persistent DTN outbox survives restart (F-08), enforces C-4 binding & H-10 KCI-signed DM, retains custody until verified 152B DeliveryAckReceipt (L-07), and checks H-2 SMS accepted flag',
      () async {
    final tmpDir = Directory.systemTemp.createTempSync('cellfall_dtn_ws_test_');
    final stateFile = File('${tmpDir.path}/dtn_state.json');
    final remoteRelayPeerBridge = CellFallMeshBridge();

    // Session 1: Seal an offline message and shut down controller + bridge!
    final phoneBridge1 =
        MeshLocalStore.loadOrCreateBridge(stateFile: stateFile);
    final phone1 = MeshTransportController(
      bridge: phoneBridge1,
      localAlias: 'Citizen Phone',
      persistenceFile: stateFile,
    );

    final remoteContact = MeshContact(
      alias: 'Hawthorne Relay',
      destHex: remoteRelayPeerBridge.localNode.destinationId,
      ed25519Hex: remoteRelayPeerBridge.localNode.ed25519PubHex,
      x25519Hex: remoteRelayPeerBridge.localNode.x25519PubHex,
      publicSubtitle: '2 hops • +7 dB SNR • Verified Relay',
      seniorSubtitle: 'Connected via neighborhood radio',
      verified: true,
    );
    phone1.contacts.add(remoteContact);

    await phone1.sendDirectMessage(
      peer: remoteContact,
      rawText: 'Persisted across restart before reaching relay!',
      seniorMode: false,
    );
    expect(phone1.pendingDtnWireHex.length, equals(1));
    phone1.dispose();
    phoneBridge1.dispose();

    // Session 2: Restart from disk -> restores identical seedHex, pinned contacts, AND queued DTN outbox!
    final phoneBridge = MeshLocalStore.loadOrCreateBridge(stateFile: stateFile);
    final phone = MeshTransportController(
      bridge: phoneBridge,
      localAlias: 'Citizen Phone',
      persistenceFile: stateFile,
    );
    expect(phone.pendingDtnWireHex.length, equals(1));
    if (!phone.contacts
        .any((c) => c.destHex == remoteContact.destHex.toLowerCase())) {
      phone.contacts.add(remoteContact);
    }
    phone.contacts.add(const MeshContact(
      alias: 'Out-of-Town Family SMS',
      destHex: 'bb22cc33dd44ee55ff66778899001122',
      x25519Hex:
          '6666666666666666666666666666666666666666666666666666666666666666',
      publicSubtitle: 'Starlink 2-Way GSM-7 SMS Relay',
      seniorSubtitle: 'Satellite SMS',
      verified: true,
      isOutOfTownSms: true,
      smsPhone: '+15035550142',
    ));

    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final receivedTypes = <String>[];
    Map<String, dynamic>? capturedSmsPayload;
    String? decryptedByRelayPeer;
    // H-8: per-connection welcome nonces, the registrations received over them, and anything the client sent
    // on a connection before that connection's welcome.
    final registrationNonces = <String>[];
    final registrationSigs = <String>[];
    final typesBeforeWelcome = <String>[];
    int badRegistrations = 0;

    server.transform(WebSocketTransformer()).listen((WebSocket ws) {
      final connNonceHex = _randomNonceHex();
      bool welcomed = false;
      // The gateway speaks first; the delay proves the client sends nothing before the welcome.
      Timer(const Duration(milliseconds: 150), () {
        welcomed = true;
        try {
          ws.add(jsonEncode(_welcomeFrame(connNonceHex)));
        } catch (_) {}
      });
      ws.listen((dynamic raw) {
        final msg = jsonDecode(raw as String) as Map<String, dynamic>;
        final type = msg['type'] as String;
        receivedTypes.add(type);
        if (!welcomed) {
          typesBeforeWelcome.add(type);
        }

        if (type == 'register_portal_client') {
          final sig = msg['authSigHex'] as String? ?? '';
          final expectedSig =
              phoneBridge.signWsRegistrationHex(authNonceHex: connNonceHex);
          if (!welcomed ||
              expectedSig == null ||
              sig != expectedSig ||
              msg['destHex'] != phoneBridge.localNode.destinationId) {
            // Like the gateway: an unsigned or wrongly signed registration closes the connection.
            badRegistrations += 1;
            unawaited(ws.close());
            return;
          }
          registrationNonces.add(connNonceHex);
          registrationSigs.add(sig);
          ws.add(jsonEncode(<String, dynamic>{
            'type': 'mesh_state',
            'demoMode': false,
            'rfLinkAttached': true,
            'channelUtilPct': 9,
            'batteryVolts': '3.36',
            'activeRepeaters': 22,
            'peers': <Map<String, dynamic>>[
              <String, dynamic>{
                'destHex': remoteRelayPeerBridge.localNode.destinationId,
                'alias': 'Hawthorne Relay',
                'ed25519Hex': remoteRelayPeerBridge.localNode.ed25519PubHex,
                'x25519Hex': remoteRelayPeerBridge.localNode.x25519PubHex,
                'hops': 2,
                'snrDb': 7,
                'trustTier': 'VerifiedDirect',
              },
            ],
            'bulletins': const <Map<String, dynamic>>[],
          }));
        } else if (type == 'tx_wire_frame') {
          final wireHex = msg['wireHex'] as String;
          // Ignore outbound DeliveryAck frames echoed back after receiving shelter reply (FrameType::UnicastData low nibble == 1)
          final byte0 = int.tryParse(wireHex.substring(0, 2), radix: 16) ?? 0;
          if ((byte0 & 0x0F) != 1) {
            return;
          }
          final senderEd = msg['senderEd25519Hex'] as String? ?? '';
          final senderX = msg['senderX25519Hex'] as String;
          final inspected = remoteRelayPeerBridge.inspectSignedFrame(
            wireFrameHex: wireHex,
            knownSenderEd25519Hex: senderEd,
            knownSenderX25519Hex: senderX,
          );
          decryptedByRelayPeer = inspected['decryptedUtf8'] as String?;

          // Extract 152-byte timestamped Ed25519 DeliveryAckReceipt from `ackWireHex` (48B header = 96 hex, 152B body = 304 hex, L-07)
          final ackWireHex = inspected['ackWireHex'] as String? ?? '';
          final receiptHex = ackWireHex.length >= 96 + 304
              ? ackWireHex.substring(96, 96 + 304)
              : '';
          final ackedPktId =
              CellFallMeshBridge.extractPacketIdFromWireHex(wireHex) ?? 0;

          final replyHex = remoteRelayPeerBridge.sealSignedDirectMessage(
            recipientDestHex: phoneBridge.localNode.destinationId,
            recipientX25519Hex: phoneBridge.localNode.x25519PubHex,
            plaintext: 'Shelter copy! Hot soup and chargers ready.',
            qosLevel: 1,
          );
          ws.add(jsonEncode(<String, dynamic>{
            'type': 'rf_tx_queued',
            'packetId': ackedPktId,
            'isBroadcast': false,
            'toaMs': 118,
          }));
          if (receiptHex.length == 304) {
            ws.add(jsonEncode(<String, dynamic>{
              'type': 'delivery_ack',
              'packetId': ackedPktId,
              'recipientHex': remoteRelayPeerBridge.localNode.destinationId,
              'receiptHex': receiptHex,
              'hops': 2,
              'toaMs': 118,
            }));
          }
          ws.add(jsonEncode(<String, dynamic>{
            'type': 'rx_wire_frame',
            'senderAlias': 'Hawthorne Relay',
            'senderDestHex': remoteRelayPeerBridge.localNode.destinationId,
            'senderEd25519Hex': remoteRelayPeerBridge.localNode.ed25519PubHex,
            'senderX25519Hex': remoteRelayPeerBridge.localNode.x25519PubHex,
            'hops': 2,
            'wireHex': replyHex,
          }));
        } else if (type == 'tx_sms_relay') {
          capturedSmsPayload = msg;
          ws.add(jsonEncode(<String, dynamic>{
            'type': 'sms_relay_result',
            'accepted': true,
            'quotaRemaining': 2,
            'message': 'Relayed via Starlink -> +15035550142 (#482910)',
          }));
        }
      });
    });

    try {
      final ok = await phone.connectRelayWebSocket(
        url: 'ws://127.0.0.1:${server.port}/ws',
      );
      expect(ok, isTrue);

      await _waitUntil(() =>
          phone.pendingDtnWireHex.isEmpty &&
          decryptedByRelayPeer ==
              'Persisted across restart before reaching relay!' &&
          phone.messages.any((m) => m.contains(
              'Hawthorne Relay: Shelter copy! Hot soup and chargers ready.')));

      expect(MeshLocalStore.loadPendingDtnOutbox(stateFile), isEmpty);
      expect(phone.activeRepeaters, equals(22));
      expect(phone.relayBatteryVolts, equals('3.36'));

      // H-8 & E10: exactly one registration, signed over this connection's welcome nonce with phoneBridge's Ed25519 key, nothing sent before it.
      expect(registrationNonces.length, equals(1));
      expect(badRegistrations, equals(0));
      expect(typesBeforeWelcome, isEmpty);
      expect(
        registrationSigs.first,
        equals(phoneBridge.signWsRegistrationHex(
            authNonceHex: registrationNonces.first)),
      );
      expect(
        registrationSigs.first,
        isNot(equals(remoteRelayPeerBridge.signWsRegistrationHex(
            authNonceHex: registrationNonces.first))),
      );
      expect(phone.activePhysicalLinkCount, equals(1));

      // Verify Ed25519 + 18-bit PoW Starlink 2-Way SMS Relay WS dispatch (C-01, P2-19, H-2, H-3)
      final smsContact =
          phone.contacts.firstWhere((c) => c.isOutOfTownSms);
      await phone.sendDirectMessage(
        peer: smsContact,
        rawText: 'Safe in Portland, power out',
        seniorMode: false,
      );

      await _waitUntil(() => receivedTypes.contains('tx_sms_relay'));
      expect(capturedSmsPayload?['senderEd25519Hex']?.length, equals(64));
      expect(capturedSmsPayload?['signatureHex']?.length, equals(128));
      expect(capturedSmsPayload?['powNonce'], isNotNull);
      await _waitUntil(() => phone.smsQuotaLeft == 2);

      // H-8: Reconnecting clears the old nonce; the new connection gets its own welcome and a fresh signature.
      await phone.disconnectRelayWebSocket();
      final reconnected = await phone.connectRelayWebSocket(
        url: 'ws://127.0.0.1:${server.port}/ws',
      );
      expect(reconnected, isTrue);
      await _waitUntil(() => registrationNonces.length == 2);
      expect(registrationNonces[1], isNot(equals(registrationNonces[0])));
      expect(registrationSigs[1], isNot(equals(registrationSigs[0])));
      expect(badRegistrations, equals(0));
      expect(typesBeforeWelcome, isEmpty);
    } finally {
      await phone.disconnectRelayWebSocket();
      await server.close(force: true);
      await Future<void>.delayed(const Duration(milliseconds: 30));
      phone.dispose();
      phoneBridge.dispose();
      remoteRelayPeerBridge.dispose();
      tmpDir.deleteSync(recursive: true);
    }
  });

  test(
      'Android BLE GATT & Wi-Fi Direct MethodChannel enforces C-5 verified link freshness (excluding unverified BLE centrals, bare Wi-Fi Direct groups, demo relays, and missing rfLinkAttached), rejects KCI/unpinned DM (H-10, E10), and decrypts KCI-signed BLE frame',
      () async {
    const channel = MethodChannel('com.yettibear.cellfall/transport');
    final calls = <MethodCall>[];
    final transmittedBleHex = <String>[];
    final verifiedBleAddrs = <String>{};

    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (MethodCall call) async {
      calls.add(call);
      switch (call.method) {
        case 'getStatus':
          return <String, dynamic>{
            'platform': 'android',
            'sdkInt': 35,
            'permissionsGranted': false,
            'locationToggleRequiredButDisabled': false,
            'bluetoothEnabled': true,
            'bleRunning': false,
            'blePeersConnected': 0,
            'bleVerifiedPeersConnected': verifiedBleAddrs.length,
            'wifiDirectRunning': false,
          };
        case 'requestPermissions':
          return true;
        case 'startBleMesh':
          return true;
        case 'startWifiDirect':
          return true;
        case 'markBlePeerVerified':
          final addr = (call.arguments as Map)['peerAddress'] as String? ?? '';
          if (addr.isNotEmpty) {
            verifiedBleAddrs.add(addr);
            return true;
          }
          return false;
        case 'txBleFrame':
          final args = call.arguments as Map;
          final hex = args['wireHex'] as String;
          final requireVerified = (args['requireVerifiedPeers'] as bool?) ?? false;
          transmittedBleHex.add(hex);
          return requireVerified ? verifiedBleAddrs.length : 1;
        case 'connectWifiDirectPeer':
          return true;
        case 'stopBleMesh':
          verifiedBleAddrs.clear();
          return true;
        case 'stopWifiDirect':
        case 'bindCaptiveWifi':
          return true;
        default:
          return null;
      }
    });

    final localBridge = CellFallMeshBridge();
    final neighborBleBridge = CellFallMeshBridge();
    final rogueBleBridge = CellFallMeshBridge();
    final ctrl = MeshTransportController(
      bridge: localBridge,
      localAlias: 'Field Tester',
    );

    try {
      final started = await ctrl.startAndroidBleAndWifiDirect();
      expect(started, isTrue);
      expect(ctrl.bleRunning, isTrue);
      expect(ctrl.wifiDirectRunning, isTrue);
      expect(
        calls.map((c) => c.method),
        containsAll(<String>[
          'requestPermissions',
          'startBleMesh',
          'startWifiDirect',
          'txBleFrame',
        ]),
      );
      expect(transmittedBleHex, isNotEmpty);

      final inspected = neighborBleBridge.inspectSignedFrame(
        wireFrameHex: transmittedBleHex.first,
      );
      expect(inspected['valid'], isTrue);
      expect(inspected['frameType'], equals('announce'));
      expect(inspected['alias'], equals('Field Tester'));

      // C-5 regressions:
      // 1) Unverified subscribed BLE central (`blePeersConnected = 1` before any verified frame),
      // 2) Bare Wi-Fi Direct group (`wifiDirectGroupFormed = true` with 0 verified UDP peers),
      // 3) Relay `mesh_state` with `activeRepeaters: 4` WITHOUT `rfLinkAttached: true`, and
      // 4) Relay `mesh_state` in `demoMode: true` even when `rfLinkAttached: true`
      // MUST ALL report `activePhysicalLinkCount == 0` and `"Queued SOS:"` (never `"✓ Transmitted SOS"`)!
      ctrl.blePeersConnected = 1;
      ctrl.wifiDirectGroupFormed = true;
      ctrl.injectRelayWsJsonForTest(jsonEncode(<String, dynamic>{
        'type': 'mesh_state',
        'demoMode': false,
        'activeRepeaters': 4,
      }));
      expect(ctrl.relayRfLinkAttached, isFalse);
      expect(ctrl.activePhysicalLinkCount, equals(0));

      ctrl.injectRelayWsJsonForTest(jsonEncode(<String, dynamic>{
        'type': 'mesh_state',
        'demoMode': true,
        'rfLinkAttached': true,
        'activeRepeaters': 4,
      }));
      expect(ctrl.activePhysicalLinkCount, equals(0));
      final unverifiedSos = await ctrl.broadcastTriage(
        triageCode: 1,
        headline: 'Unverified central + bare P2P + demo relay',
      );
      expect(unverifiedSos, startsWith('Queued SOS:'));

      // Fresh cryptographically verified BLE Announce from `AA:BB:CC:DD:EE:01` marks the BLE peer verified (`C-5`)!
      final neighborAnnHex =
          neighborBleBridge.buildAnnounceHex(alias: 'Heltec Relay');
      expect(
        ctrl.handleInboundWireHex(
          neighborAnnHex,
          transportLabel: 'BLE',
          blePeerAddress: 'AA:BB:CC:DD:EE:01',
        ),
        equals(InboundWireResult.freshVerified),
      );
      await _waitUntil(() => verifiedBleAddrs.contains('AA:BB:CC:DD:EE:01'));
      expect(ctrl.contacts.any((c) => c.alias == 'Heltec Relay'), isTrue);
      expect(ctrl.activePhysicalLinkCount, equals(1));

      final verifiedBleSos = await ctrl.broadcastTriage(
        triageCode: 1,
        headline: 'Verified BLE link SOS',
      );
      expect(verifiedBleSos, startsWith('✓ Transmitted SOS:'));

      // E10 & H-10 / N-11 regression: `rogueBleBridge` seals a DM ECDH-encrypted TO `localBridge.x25519PubHex`
      // (so outer ChaCha20-Poly1305 AEAD decrypts!), both without pinned identity and with Heltec Relay's
      // spoofed sender keys -> MUST be rejected at C-4 / inner-Ed25519 verification and never displayed!
      final rogueEncryptedToLocalHex = rogueBleBridge.sealSignedDirectMessage(
        recipientDestHex: localBridge.localNode.destinationId,
        recipientX25519Hex: localBridge.localNode.x25519PubHex,
        plaintext: 'Unauthenticated BLE DM attempt!',
        qosLevel: 1,
      );
      expect(
        ctrl.handleInboundWireHex(rogueEncryptedToLocalHex, transportLabel: 'BLE'),
        equals(InboundWireResult.rejected),
      );
      expect(
        ctrl.handleInboundWireHex(
          rogueEncryptedToLocalHex,
          explicitSenderEd25519Hex: neighborBleBridge.localNode.ed25519PubHex,
          explicitSenderX25519Hex: neighborBleBridge.localNode.x25519PubHex,
          transportLabel: 'BLE',
        ),
        equals(InboundWireResult.rejected),
      );
      expect(
        ctrl.messages
            .any((m) => m.contains('Unauthenticated BLE DM attempt!')),
        isFalse,
      );

      final neighborDmHex = neighborBleBridge.sealSignedDirectMessage(
        recipientDestHex: localBridge.localNode.destinationId,
        recipientX25519Hex: localBridge.localNode.x25519PubHex,
        plaintext: 'BLE GATT 247B MTU Wire v2 link verified!',
        qosLevel: 1,
      );
      expect(
        ctrl.handleInboundWireHex(
          neighborDmHex,
          transportLabel: 'BLE',
          blePeerAddress: 'AA:BB:CC:DD:EE:01',
        ),
        equals(InboundWireResult.freshVerified),
      );
      expect(
        ctrl.messages.any((m) => m.contains(
            'Heltec Relay: BLE GATT 247B MTU Wire v2 link verified!')),
        isTrue,
      );
    } finally {
      ctrl.dispose();
      localBridge.dispose();
      neighborBleBridge.dispose();
      rogueBleBridge.dispose();
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
    }
  });

  test(
      'M-05: a destination pinned as an out-of-town SMS contact is never sealed to as a mesh DM; H-2: SMS is reported sent only on accepted == true',
      () async {
    final phoneBridge = CellFallMeshBridge();
    final bobBridge = CellFallMeshBridge();
    final phone = MeshTransportController(
      bridge: phoneBridge,
      localAlias: 'Citizen Phone',
    );

    try {
      final bobDest = bobBridge.localNode.destinationId;
      // Pinned as SMS-only even though Bob's keys are genuinely bound to this destination.
      final smsPinned = MeshContact(
        alias: 'Out-of-Town Bob SMS',
        destHex: bobDest,
        ed25519Hex: bobBridge.localNode.ed25519PubHex,
        x25519Hex: bobBridge.localNode.x25519PubHex,
        publicSubtitle: 'Starlink 2-Way GSM-7 SMS Relay',
        seniorSubtitle: 'Satellite SMS',
        verified: true,
        isOutOfTownSms: true,
        smsPhone: '+15035550142',
      );
      phone.contacts.add(smsPinned);
      expect(phone.pendingDtnWireHex, isEmpty);

      // The SMS contact takes the SMS path only (offline here, so an explicit notice); nothing is sealed or queued.
      final viaPinned = await phone.sendDirectMessage(
        peer: smsPinned,
        rawText: 'Checking in',
        seniorMode: false,
      );
      expect(viaPinned, contains('Cannot send Starlink SMS'));
      expect(phone.pendingDtnWireHex, isEmpty);

      // A mesh-flagged record for the same destination still resolves to the pinned SMS record.
      final meshCopy = MeshContact(
        alias: 'Bob (mesh copy)',
        destHex: bobDest.toUpperCase(),
        ed25519Hex: bobBridge.localNode.ed25519PubHex,
        x25519Hex: bobBridge.localNode.x25519PubHex,
        publicSubtitle: 'Live Mesh Peer',
        seniorSubtitle: 'Nearby',
        verified: true,
      );
      final viaMeshCopy = await phone.sendDirectMessage(
        peer: meshCopy,
        rawText: 'Checking in again',
        seniorMode: false,
      );
      expect(viaMeshCopy, contains('Cannot send Starlink SMS'));
      expect(viaMeshCopy, contains('Out-of-Town Bob SMS'));
      expect(phone.pendingDtnWireHex, isEmpty);

      // An SMS-style record with unbound keys presented as a mesh contact is refused by C-4 and never sealed.
      final unbound = MeshContact(
        alias: 'Unbound Family',
        destHex: 'bb22cc33dd44ee55ff66778899001122',
        x25519Hex: '66' * 32,
        publicSubtitle: 'Live Mesh Peer',
        seniorSubtitle: 'Nearby',
        verified: true,
      );
      final viaUnbound = await phone.sendDirectMessage(
        peer: unbound,
        rawText: 'Should never be sealed',
        seniorMode: false,
      );
      expect(viaUnbound, contains('failed DestinationId verification'));
      expect(phone.pendingDtnWireHex, isEmpty);

      // H-2: Only `accepted == true` counts as sent; a bare quota or a non-boolean `accepted` is "not sent".
      int notSentCount() => phone.messages
          .where((m) => m.startsWith('[Starlink SMS Not Sent]'))
          .length;
      final notSentBefore = notSentCount();
      phone.injectRelayWsJsonForTest(jsonEncode(<String, dynamic>{
        'type': 'sms_relay_result',
        'quotaRemaining': 2,
      }));
      expect(notSentCount(), equals(notSentBefore + 1));
      expect(phone.smsQuotaLeft, equals(2));
      phone.injectRelayWsJsonForTest(jsonEncode(<String, dynamic>{
        'type': 'sms_relay_result',
        'accepted': 'true',
        'quotaRemaining': 1,
      }));
      expect(notSentCount(), equals(notSentBefore + 2));
      phone.injectRelayWsJsonForTest(jsonEncode(<String, dynamic>{
        'type': 'sms_relay_result',
        'accepted': true,
        'quotaRemaining': 0,
        'message': 'Relayed via Starlink',
      }));
      expect(notSentCount(), equals(notSentBefore + 2));
      expect(phone.smsQuotaLeft, equals(0));
    } finally {
      phone.dispose();
      phoneBridge.dispose();
      bobBridge.dispose();
    }
  });

  test(
      'H-8: relay client sends nothing before a well-formed gateway welcome, then registers once with a signature over that nonce before any relay traffic',
      () async {
    final phoneBridge = CellFallMeshBridge();
    final peerBridge = CellFallMeshBridge();
    final phone = MeshTransportController(
      bridge: phoneBridge,
      localAlias: 'Citizen Phone',
    );
    final peerContact = MeshContact(
      alias: 'Hawthorne Neighbor',
      destHex: peerBridge.localNode.destinationId,
      ed25519Hex: peerBridge.localNode.ed25519PubHex,
      x25519Hex: peerBridge.localNode.x25519PubHex,
      publicSubtitle: 'Verified Relay',
      seniorSubtitle: 'Neighbor',
      verified: true,
    );
    const smsContact = MeshContact(
      alias: 'Out-of-Town Family SMS',
      destHex: 'bb22cc33dd44ee55ff66778899001122',
      x25519Hex:
          '6666666666666666666666666666666666666666666666666666666666666666',
      publicSubtitle: 'Starlink 2-Way GSM-7 SMS Relay',
      seniorSubtitle: 'Satellite SMS',
      verified: true,
      isOutOfTownSms: true,
      smsPhone: '+15035550142',
    );
    phone.contacts.add(peerContact);
    phone.contacts.add(smsContact);

    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final received = <Map<String, dynamic>>[];
    final serverSide = Completer<WebSocket>();
    server.transform(WebSocketTransformer()).listen((WebSocket ws) {
      if (!serverSide.isCompleted) {
        serverSide.complete(ws);
      }
      ws.listen((dynamic raw) {
        received.add(jsonDecode(raw as String) as Map<String, dynamic>);
      });
    });
    int registrations() =>
        received.where((m) => m['type'] == 'register_portal_client').length;

    try {
      final ok = await phone.connectRelayWebSocket(
        url: 'ws://127.0.0.1:${server.port}/ws',
      );
      expect(ok, isTrue);
      final gw = await serverSide.future.timeout(const Duration(seconds: 4));

      // Before any welcome: a mesh DM stays in the DTN outbox and an SMS is refused; nothing reaches the gateway.
      await phone.sendDirectMessage(
        peer: peerContact,
        rawText: 'Queued until registered',
        seniorMode: false,
      );
      expect(phone.pendingDtnWireHex.length, equals(1));
      final smsBeforeWelcome = await phone.sendDirectMessage(
        peer: smsContact,
        rawText: 'Not before registration',
        seniorMode: false,
      );
      expect(smsBeforeWelcome, contains('Cannot send Starlink SMS'));
      await Future<void>.delayed(const Duration(milliseconds: 150));
      expect(received, isEmpty);

      // Malformed welcomes are ignored: no registration and no relay traffic.
      final validNonceHex = _randomNonceHex();
      for (final bad in <Map<String, dynamic>>[
        <String, dynamic>{
          'type': 'welcome',
          'authNonceHex': 'ab' * 15,
          'regDomain': kWsRegistrationDomain,
        },
        <String, dynamic>{
          'type': 'welcome',
          'authNonceHex': 'ab' * 17,
          'regDomain': kWsRegistrationDomain,
        },
        <String, dynamic>{
          'type': 'welcome',
          'authNonceHex': 'zz' * 16,
          'regDomain': kWsRegistrationDomain,
        },
        <String, dynamic>{
          'type': 'welcome',
          'authNonceHex': 'AB' * 16,
          'regDomain': kWsRegistrationDomain,
        },
        <String, dynamic>{
          'type': 'welcome',
          'authNonceHex': '00' * 16,
          'regDomain': kWsRegistrationDomain,
        },
        <String, dynamic>{
          'type': 'welcome',
          'authNonceHex': validNonceHex,
          'regDomain': 'cellfall.ws.reg.v0',
        },
        <String, dynamic>{
          'type': 'welcome',
          'authNonceHex': validNonceHex,
        },
        <String, dynamic>{
          'type': 'welcome',
          'regDomain': kWsRegistrationDomain,
        },
        <String, dynamic>{
          'type': 'welcome',
          'authNonceHex': 12345,
          'regDomain': kWsRegistrationDomain,
        },
      ]) {
        gw.add(jsonEncode(bad));
      }
      await Future<void>.delayed(const Duration(milliseconds: 200));
      expect(received, isEmpty);
      expect(phone.relayConnected, isTrue);

      // A well-formed welcome: the FIRST message is the signed registration, then the queued DM is flushed.
      gw.add(jsonEncode(_welcomeFrame(validNonceHex)));
      await _waitUntil(
          () => received.any((m) => m['type'] == 'tx_wire_frame'));
      final reg = received.first;
      expect(reg['type'], equals('register_portal_client'));
      expect(reg['authSigHex'], matches(RegExp(r'^[0-9a-f]{128}$')));
      expect(
        reg['authSigHex'],
        equals(phoneBridge.signWsRegistrationHex(authNonceHex: validNonceHex)),
      );
      expect(
        reg['authSigHex'],
        isNot(equals(
            phoneBridge.signWsRegistrationHex(authNonceHex: _randomNonceHex()))),
      );
      expect(reg['destHex'], equals(phoneBridge.localNode.destinationId));
      expect(reg['ed25519Hex'], equals(phoneBridge.localNode.ed25519PubHex));
      expect(reg['x25519Hex'], equals(phoneBridge.localNode.x25519PubHex));
      expect(registrations(), equals(1));

      // A repeated welcome on the same connection does not trigger a second registration.
      gw.add(jsonEncode(_welcomeFrame(_randomNonceHex())));
      await Future<void>.delayed(const Duration(milliseconds: 150));
      expect(registrations(), equals(1));
    } finally {
      await phone.disconnectRelayWebSocket();
      await server.close(force: true);
      await Future<void>.delayed(const Duration(milliseconds: 30));
      phone.dispose();
      phoneBridge.dispose();
      peerBridge.dispose();
    }
  });

  test(
      'C-5 Defect A & B-CLI-4: fresh relay link + relay_unavailable retains SOS in DTN outbox (length == 1) with zero Transmitted text, defaults missing GPS to i32::MIN, and transitions to Transmitted only on matching rf_tx_queued',
      () async {
    final phoneBridge = CellFallMeshBridge();
    final relayPeerBridge = CellFallMeshBridge();
    final phone = MeshTransportController(
      bridge: phoneBridge,
      localAlias: 'Citizen Phone',
    );

    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final serverSide = Completer<WebSocket>();
    final receivedSosFrames = <String>[];
    server.transform(WebSocketTransformer()).listen((WebSocket ws) {
      final nonceHex = _randomNonceHex();
      if (!serverSide.isCompleted) {
        serverSide.complete(ws);
      }
      ws.add(jsonEncode(_welcomeFrame(nonceHex)));
      ws.listen((dynamic raw) {
        final msg = jsonDecode(raw as String) as Map<String, dynamic>;
        final type = msg['type'] as String? ?? '';
        if (type == 'register_portal_client') {
          ws.add(jsonEncode(<String, dynamic>{
            'type': 'mesh_state',
            'demoMode': false,
            'rfLinkAttached': true,
            'channelUtilPct': 6,
            'activeRepeaters': 5,
            'peers': <Map<String, dynamic>>[
              <String, dynamic>{
                'destHex': relayPeerBridge.localNode.destinationId,
                'alias': 'Roof Mast',
                'ed25519Hex': relayPeerBridge.localNode.ed25519PubHex,
                'x25519Hex': relayPeerBridge.localNode.x25519PubHex,
                'hops': 1,
                'snrDb': 9,
                'trustTier': 'VerifiedDirect',
              },
            ],
          }));
        } else if (type == 'tx_sos_frame') {
          receivedSosFrames.add(msg['wireHex'] as String? ?? '');
        }
      });
    });

    try {
      final connected = await phone.connectRelayWebSocket(
        url: 'ws://127.0.0.1:${server.port}/ws',
      );
      expect(connected, isTrue);
      final gw = await serverSide.future.timeout(const Duration(seconds: 4));
      await _waitUntil(() =>
          phone.relayRfLinkAttached &&
          phone.contacts.any((c) => c.alias == 'Roof Mast'));
      expect(phone.activePhysicalLinkCount, equals(1));

      // 1) Broadcast SOS with a fresh verified relay link (and 0 local BLE/UDP links):
      //    MUST immediately enqueue to DTN outbox, default missing GPS to i32::MIN (-2147483648),
      //    show "Sending SOS:", and contain ZERO "Transmitted" text before gateway replies!
      final initialSummary = await phone.broadcastTriage(
        triageCode: 2,
        headline: 'Trapped on 2nd floor',
      );
      expect(phone.pendingDtnWireHex.length, equals(1));
      expect(initialSummary, startsWith('Sending SOS:'));
      expect(initialSummary.contains('Transmitted'), isFalse);
      expect(phone.latestSosStatusBanner, startsWith('Sending SOS:'));
      expect(
        phone.messages.any((m) => m.contains('Transmitted')),
        isFalse,
        reason: 'C-5 Defect A: Must never claim Transmitted before rf_tx_queued arrives!',
      );

      await _waitUntil(() => receivedSosFrames.length == 1);
      final sosHex = receivedSosFrames.single;
      final sosPktId = CellFallMeshBridge.extractPacketIdFromWireHex(sosHex)!;

      // B-CLI-4 / N-10: Verify default coordinates without GPS fix are both i32::MIN (-2147483648), NOT (0, 0)!
      final inspectedSos = relayPeerBridge.inspectSignedFrame(
        wireFrameHex: sosHex,
      );
      expect(inspectedSos['valid'], isTrue);
      expect(inspectedSos['latE6'], equals(CellFallMeshBridge.kUnknownCoordE6));
      expect(inspectedSos['lonE6'], equals(CellFallMeshBridge.kUnknownCoordE6));

      // 2) Gateway answers `relay_unavailable` -> outbox length MUST remain 1, banner switches to
      //    "Not sent yet — saved, will retry", and ZERO "Transmitted" text exists anywhere!
      gw.add(jsonEncode(<String, dynamic>{
        'type': 'relay_unavailable',
        'packetId': sosPktId,
        'isBroadcast': true,
        'reason': 'NO RF RADIO OR WAN WORMHOLE ATTACHED — SOS NOT TRANSMITTED',
      }));
      await _waitUntil(() =>
          (phone.latestSosStatusBanner ?? '')
              .startsWith('Not sent yet — saved, will retry'));
      expect(phone.relayRfLinkAttached, isFalse);
      expect(phone.pendingDtnWireHex.length, equals(1));
      expect(
        phone.messages.any((m) => m.contains('Transmitted')),
        isFalse,
      );

      // 3) Re-attach RF link and deliver matching `rf_tx_queued` (`rfDispatched: true`) ->
      //    banner transitions to "✓ Transmitted SOS:" while retaining outbox entry until receipt/TTL!
      gw.add(jsonEncode(<String, dynamic>{
        'type': 'mesh_state',
        'demoMode': false,
        'rfLinkAttached': true,
        'channelUtilPct': 7,
        'activeRepeaters': 5,
        'peers': <Map<String, dynamic>>[
          <String, dynamic>{
            'destHex': relayPeerBridge.localNode.destinationId,
            'alias': 'Roof Mast',
            'ed25519Hex': relayPeerBridge.localNode.ed25519PubHex,
            'x25519Hex': relayPeerBridge.localNode.x25519PubHex,
            'hops': 1,
            'snrDb': 9,
            'trustTier': 'VerifiedDirect',
          },
        ],
      }));
      gw.add(jsonEncode(<String, dynamic>{
        'type': 'rf_tx_queued',
        'packetId': sosPktId,
        'isBroadcast': true,
        'rfDispatched': true,
        'wormholeForwarded': false,
        'toaMs': 275,
      }));
      await _waitUntil(() =>
          (phone.latestSosStatusBanner ?? '')
              .startsWith('✓ Transmitted SOS:'));
      expect(
        phone.pendingDtnWireHex.length,
        equals(1),
        reason: 'C-5 Defect A (4): Outbox entry must stay retained until verified receipt or TTL!',
      );
    } finally {
      await phone.disconnectRelayWebSocket();
      await server.close(force: true);
      await Future<void>.delayed(const Duration(milliseconds: 30));
      phone.dispose();
      phoneBridge.dispose();
      relayPeerBridge.dispose();
    }
  });
}
