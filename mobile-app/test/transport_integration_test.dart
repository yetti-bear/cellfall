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
      'Live UDP 1400B mesh socket discovers Ed25519 peer and delivers Dual-X25519 + PoW DM & P0 SOS',
      () async {
    final aliceBridge = CellFallMeshBridge();
    final bobBridge = CellFallMeshBridge();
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

      final aliceOnBob =
          bob.contacts.firstWhere((c) => c.alias == 'Alice Pixel-9');
      expect(aliceOnBob.destHex, equals(aliceBridge.localNode.destinationId));

      // 2. Unverified P2Public DM (with 16-bit BLAKE3 Micro-PoW + Dual-X25519 AEAD) over UDP
      await bob.sendDirectMessage(
        peer: aliceOnBob,
        rawText: 'Off-grid UDP 19150 high-BW link working!',
        seniorMode: false,
      );

      await _waitUntil(() => alice.messages.any((m) =>
          m.contains('Bob Galaxy-S25: Off-grid UDP 19150 high-BW link working!')));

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
    }
  });

  test(
      'Live 192.168.4.1 Relay WebSocket protocol flushes queued DTN outbox, decrypts E2EE reply, and tracks Starlink SMS',
      () async {
    final phoneBridge = CellFallMeshBridge();
    final remoteRelayPeerBridge = CellFallMeshBridge();
    final phone = MeshTransportController(
      bridge: phoneBridge,
      localAlias: 'Citizen Phone',
    );

    // Pre-register the remote peer contact so phone can queue an offline DTN message first
    final remoteContact = MeshContact(
      alias: 'Hawthorne Shelter Relay',
      destHex: remoteRelayPeerBridge.localNode.destinationId,
      x25519Hex: remoteRelayPeerBridge.localNode.x25519PubHex,
      publicSubtitle: '2 hops • +7 dB SNR • Verified Relay',
      seniorSubtitle: 'Connected via neighborhood radio',
      verified: true,
    );
    phone.contacts.insert(0, remoteContact);

    // Send while offline -> must queue in local DTN outbox
    await phone.sendDirectMessage(
      peer: remoteContact,
      rawText: 'Queued while walking toward relay box',
      seniorMode: false,
    );
    expect(phone.pendingDtnWireHex.length, equals(1));

    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    final receivedTypes = <String>[];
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
            'type': 'delivery_ack',
            'hops': 2,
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
          ws.add(jsonEncode(<String, dynamic>{
            'type': 'sms_relay_result',
            'quotaRemaining': 2,
            'message': 'Relayed via Starlink -> +15035550199 (#4101)',
          }));
        }
      });
    });

    try {
      final ok = await phone.connectRelayWebSocket(
        url: 'ws://127.0.0.1:${server.port}/ws',
      );
      expect(ok, isTrue);

      // Wait for DTN flush -> server decryption -> E2EE reply reception
      await _waitUntil(() =>
          phone.pendingDtnWireHex.isEmpty &&
          decryptedByRelayPeer == 'Queued while walking toward relay box' &&
          phone.messages.any((m) => m.contains(
              'Hawthorne Shelter Relay: Shelter copy! Hot soup and chargers ready.')));

      expect(phone.activeRepeaters, equals(22));
      expect(phone.relayBatteryVolts, equals('3.36'));

      // Verify Starlink 2-Way SMS Relay WS dispatch
      final smsContact =
          phone.contacts.firstWhere((c) => c.isOutOfTownSms);
      await phone.sendDirectMessage(
        peer: smsContact,
        rawText: 'Safe in Portland, power out',
        seniorMode: false,
      );

      await _waitUntil(() => receivedTypes.contains('tx_sms_relay'));
      expect(phone.smsQuotaLeft, equals(2));
    } finally {
      await phone.disconnectRelayWebSocket();
      phone.dispose();
      phoneBridge.dispose();
      remoteRelayPeerBridge.dispose();
      await server.close(force: true);
    }
  });

  test(
      'Android BLE GATT & Wi-Fi Direct MethodChannel transmits signed Announce and decrypts inbound BLE frame',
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
      expect(calls.map((c) => c.method),
          containsAll(<String>['requestPermissions', 'startBleMesh', 'startWifiDirect', 'txBleFrame']));
      expect(transmittedBleHex, isNotEmpty);

      // Neighbor phone inspects the BLE Announce transmitted by our Android channel!
      final inspected = neighborBleBridge.inspectFrame(
        wireFrameHex: transmittedBleHex.first,
      );
      expect(inspected['valid'], isTrue);
      expect(inspected['frameType'], equals('announce'));
      expect(inspected['alias'], equals('Android Field Tester'));

      // Neighbor phone sends its own signed BLE Announce + E2EE DM back over BLE GATT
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
        plaintext: 'BLE GATT 512B MTU link verified!',
        qosLevel: 1,
      );
      ctrl.handleInboundWireHex(neighborDmHex, transportLabel: 'BLE');
      expect(
        ctrl.messages.any((m) =>
            m.contains('Heltec Pocket Relay: BLE GATT 512B MTU link verified!')),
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
