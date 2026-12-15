import 'dart:convert';
import 'dart:io';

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

      alice.addExplicitUdpPeer(InternetAddress.loopbackIPv4, bobPort);
      bob.addExplicitUdpPeer(InternetAddress.loopbackIPv4, alicePort);

      // 1. Mutual Ed25519 + SEAD-chained Announce discovery over live UDP sockets
      await alice.broadcastSignedAnnounce();
      await bob.broadcastSignedAnnounce();

      await _waitUntil(() =>
          bob.contacts.any((c) => c.alias == 'Alice Pixel-9') &&
          alice.contacts.any((c) => c.alias == 'Bob Galaxy-S25'));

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

    server.transform(WebSocketTransformer()).listen((WebSocket ws) {
      ws.listen((dynamic raw) {
        final msg = jsonDecode(raw as String) as Map<String, dynamic>;
        final type = msg['type'] as String;
        receivedTypes.add(type);

        if (type == 'register_portal_client') {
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

      // Verify Ed25519 + 16-bit PoW Starlink 2-Way SMS Relay WS dispatch (C-01, P2-19, H-2)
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
      'Android BLE GATT & Wi-Fi Direct MethodChannel transmits signed Wire v2 Announce, rejects unsigned DM (H-10), and decrypts KCI-signed BLE frame',
      () async {
    const channel = MethodChannel('com.yettibear.cellfall/transport');
    final calls = <MethodCall>[];
    final transmittedBleHex = <String>[];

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
            'wifiDirectRunning': false,
          };
        case 'requestPermissions':
          return true;
        case 'startBleMesh':
          return true;
        case 'startWifiDirect':
          return true;
        case 'txBleFrame':
          final hex = (call.arguments as Map)['wireHex'] as String;
          transmittedBleHex.add(hex);
          return 1;
        case 'connectWifiDirectPeer':
          return true;
        case 'stopBleMesh':
        case 'stopWifiDirect':
        case 'bindCaptiveWifi':
          return true;
        default:
          return null;
      }
    });

    final localBridge = CellFallMeshBridge();
    final neighborBleBridge = CellFallMeshBridge();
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

      final neighborAnnHex =
          neighborBleBridge.buildAnnounceHex(alias: 'Heltec Relay');
      ctrl.handleInboundWireHex(neighborAnnHex, transportLabel: 'BLE');
      expect(
        ctrl.contacts.any((c) => c.alias == 'Heltec Relay'),
        isTrue,
      );

      // H-10 regression: unsigned `sealDirectMessage` MUST be rejected over BLE!
      final unsignedBleDmHex = neighborBleBridge.sealDirectMessage(
        recipientDestHex: localBridge.localNode.destinationId,
        recipientX25519Hex: localBridge.localNode.x25519PubHex,
        plaintext: 'Unsigned KCI spoof attempt!',
        qosLevel: 1,
      );
      expect(
        ctrl.handleInboundWireHex(unsignedBleDmHex, transportLabel: 'BLE'),
        isFalse,
      );

      final neighborDmHex = neighborBleBridge.sealSignedDirectMessage(
        recipientDestHex: localBridge.localNode.destinationId,
        recipientX25519Hex: localBridge.localNode.x25519PubHex,
        plaintext: 'BLE GATT 247B MTU Wire v2 link verified!',
        qosLevel: 1,
      );
      expect(
        ctrl.handleInboundWireHex(neighborDmHex, transportLabel: 'BLE'),
        isTrue,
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
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(channel, null);
    }
  });
}
