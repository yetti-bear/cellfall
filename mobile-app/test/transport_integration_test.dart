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
      'Live UDP 1400B mesh socket discovers Ed25519 peer, resists alias-spoof overwrite (F-03), and delivers Wire v2 DM & SOS',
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

      // 1. Mutual Ed25519-signed Announce discovery over live UDP sockets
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

      // 2. Wire v2 DM (with 16-bit header-bound BLAKE3 Micro-PoW + Dual-X25519 AEAD) over UDP
      await bob.sendDirectMessage(
        peer: aliceOnBob,
        rawText: 'Off-grid Wire v2 UDP 19150 high-BW link working!',
        seniorMode: false,
      );

      await _waitUntil(() => alice.messages.any((m) => m.contains(
          'Bob Galaxy-S25: Off-grid Wire v2 UDP 19150 high-BW link working!')));

      // 3. P0 SOS Broadcast over live UDP
      await alice.broadcastTriage(
        triageCode: 1,
        headline: 'Sprained ankle at Hawthorne Ferry',
      );

      await _waitUntil(() => bob.messages
          .any((m) => m.contains('Sprained ankle at Hawthorne Ferry')));
    } finally {
      alice.dispose();
      bob.dispose();
      aliceBridge.dispose();
      bobBridge.dispose();
      malloryBridge.dispose();
    }
  });

  test(
      'Persistent DTN outbox survives restart (F-08), flushes over Relay WS, and sends Ed25519-signed tx_sms_relay (C-01)',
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
      alias: 'Hawthorne Shelter Relay',
      destHex: remoteRelayPeerBridge.localNode.destinationId,
      x25519Hex: remoteRelayPeerBridge.localNode.x25519PubHex,
      publicSubtitle: '2 hops • +7 dB SNR • Verified Relay',
      seniorSubtitle: 'Connected via neighborhood radio',
      verified: true,
    );
    phone1.contacts.add(remoteContact);

    await phone1.sendDirectMessage(
      peer: remoteContact,
      rawText: 'Persisted across process restart before reaching relay!',
      seniorMode: false,
    );
    expect(phone1.pendingDtnWireHex.length, equals(1));
    phone1.dispose();
    phoneBridge1.dispose();

    // Session 2: Restart from disk -> restores identical seedHex AND queued DTN outbox!
    final phoneBridge = MeshLocalStore.loadOrCreateBridge(stateFile: stateFile);
    final phone = MeshTransportController(
      bridge: phoneBridge,
      localAlias: 'Citizen Phone',
      persistenceFile: stateFile,
    );
    expect(phone.pendingDtnWireHex.length, equals(1));
    phone.contacts.add(remoteContact);
    phone.contacts.add(const MeshContact(
      alias: 'Out-of-Town Family SMS',
      destHex: 'bb22cc33dd44ee55ff66778899001122',
      x25519Hex:
          '6666666666666666666666666666666666666666666666666666666666666666',
      publicSubtitle: 'Starlink 2-Way GSM-7 SMS Relay',
      seniorSubtitle: 'Satellite SMS',
      verified: true,
      isOutOfTownSms: true,
      smsPhone: '+15035550199',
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
            'channelUtilPct': 9,
            'batteryVolts': '3.36',
            'activeRepeaters': 22,
            'peers': <Map<String, dynamic>>[
              <String, dynamic>{
                'destHex': remoteRelayPeerBridge.localNode.destinationId,
                'alias': 'Hawthorne Shelter Relay',
                'x25519Hex': remoteRelayPeerBridge.localNode.x25519PubHex,
                'hops': 2,
                'snrDb': 7,
                'trustTier': 'VerifiedDirect',
              },
            ],
            'bulletins': <Map<String, dynamic>>[
              <String, dynamic>{
                'source': 'NWS PORTLAND',
                'summary': 'Clear skies; solar repeaters charging at peak output.',
              },
            ],
          }));
        } else if (type == 'tx_wire_frame') {
          final wireHex = msg['wireHex'] as String;
          final senderX = msg['senderX25519Hex'] as String;
          decryptedByRelayPeer = remoteRelayPeerBridge.openDirectMessage(
            senderX25519Hex: senderX,
            wireFrameHex: wireHex,
          );

          final replyHex = remoteRelayPeerBridge.sealDirectMessage(
            recipientDestHex: phoneBridge.localNode.destinationId,
            recipientX25519Hex: phoneBridge.localNode.x25519PubHex,
            plaintext: 'Shelter copy! Hot soup and chargers ready.',
            qosLevel: 1,
          );
          ws.add(jsonEncode(<String, dynamic>{
            'type': 'rf_tx_queued',
            'toaMs': 118,
          }));
          ws.add(jsonEncode(<String, dynamic>{
            'type': 'rx_wire_frame',
            'senderAlias': 'Hawthorne Shelter Relay',
            'senderDestHex': remoteRelayPeerBridge.localNode.destinationId,
            'senderX25519Hex': remoteRelayPeerBridge.localNode.x25519PubHex,
            'hops': 2,
            'wireHex': replyHex,
          }));
        } else if (type == 'tx_sms_relay') {
          capturedSmsPayload = msg;
          ws.add(jsonEncode(<String, dynamic>{
            'type': 'sms_relay_result',
            'quotaRemaining': 2,
            'message': 'Relayed via Starlink -> +15035550199 (#482910)',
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
              'Persisted across process restart before reaching relay!' &&
          phone.messages.any((m) => m.contains(
              'Hawthorne Shelter Relay: Shelter copy! Hot soup and chargers ready.')));

      expect(MeshLocalStore.loadPendingDtnOutbox(stateFile), isEmpty);
      expect(phone.activeRepeaters, equals(22));
      expect(phone.relayBatteryVolts, equals('3.36'));

      // Verify Ed25519-signed Starlink 2-Way SMS Relay WS dispatch (C-01)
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
      await _waitUntil(() => phone.smsQuotaLeft == 2);
    } finally {
      await phone.disconnectRelayWebSocket();
      phone.dispose();
      phoneBridge.dispose();
      remoteRelayPeerBridge.dispose();
      await server.close(force: true);
      tmpDir.deleteSync(recursive: true);
    }
  });

  test(
      'Android BLE GATT & Wi-Fi Direct MethodChannel transmits signed Wire v2 Announce and decrypts inbound BLE frame',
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
      localAlias: 'Android Field Tester',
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

      final inspected = neighborBleBridge.inspectFrame(
        wireFrameHex: transmittedBleHex.first,
      );
      expect(inspected['valid'], isTrue);
      expect(inspected['frameType'], equals('announce'));
      expect(inspected['alias'], equals('Android Field Tester'));

      final neighborAnnHex =
          neighborBleBridge.buildAnnounceHex(alias: 'Heltec Pocket Relay');
      ctrl.handleInboundWireHex(neighborAnnHex, transportLabel: 'BLE');
      expect(
        ctrl.contacts.any((c) => c.alias == 'Heltec Pocket Relay'),
        isTrue,
      );

      final neighborDmHex = neighborBleBridge.sealDirectMessage(
        recipientDestHex: localBridge.localNode.destinationId,
        recipientX25519Hex: localBridge.localNode.x25519PubHex,
        plaintext: 'BLE GATT 512B MTU Wire v2 link verified!',
        qosLevel: 1,
      );
      ctrl.handleInboundWireHex(neighborDmHex, transportLabel: 'BLE');
      expect(
        ctrl.messages.any((m) => m.contains(
            'Heltec Pocket Relay: BLE GATT 512B MTU Wire v2 link verified!')),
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
