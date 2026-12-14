import 'dart:convert';
import 'dart:io';

import 'package:cellfall_mobile/main.dart';
import 'package:cellfall_mobile/mesh_ffi_bridge.dart';
import 'package:cellfall_mobile/mesh_transport.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
      'Native Rust mesh-ffi Wire v2 KCI-signed E2EE roundtrip (P2-42), fail-closed library check (F-01), 1:1 phrase backup (P2-33), and fail-closed corrupt vault guard (P2-25)',
      () {
    // F-01: Must fail closed with StateError if native libmesh_ffi.so is unavailable (zero plaintext fallback)
    expect(
      () => CellFallMeshBridge(
        explicitLibraryPath: '/nonexistent/libmesh_ffi.so',
        allowCandidateFallback: false,
      ),
      throwsStateError,
    );

    final tmpDir =
        Directory.systemTemp.createTempSync('cellfall_persist_test_');
    final stateFile = File('${tmpDir.path}/node_state.json');
    final corruptFile = File('${tmpDir.path}/corrupt_state.json');

    try {
      final alice = MeshLocalStore.loadOrCreateBridge(stateFile: stateFile);
      final bob = CellFallMeshBridge();
      expect(alice.localNode.nativeRustBacked, isTrue);
      expect(alice.localNode.brandName, equals('CellFall™'));
      expect(alice.localNode.brandUpper, equals('CELLFALL™'));
      expect(alice.localNode.seedHex.length, equals(64));

      // P2-33: Displayed 12-word transfer phrase must roundtrip 1:1 to the exact identity!
      final originalPhrase = alice.localNode.transferPhrase;
      expect(originalPhrase.split('-').length, equals(12));
      final originalDest = alice.localNode.destinationId;
      final originalX25519 = alice.localNode.x25519PubHex;
      final originalEd25519 = alice.localNode.ed25519PubHex;

      final phraseRestored = CellFallMeshBridge(
        transferPhrase: originalPhrase,
        restoreFromPhraseOnly: true,
      );
      expect(phraseRestored.localNode.destinationId, equals(originalDest));
      expect(phraseRestored.localNode.x25519PubHex, equals(originalX25519));
      expect(phraseRestored.localNode.ed25519PubHex, equals(originalEd25519));
      phraseRestored.dispose();

      // P2-42: Seal inner-signed KCI-resistant E2EE frame and verify decrypt + inner Ed25519 signature
      final wireHex = alice.sealSignedDirectMessage(
        recipientDestHex: bob.localNode.destinationId,
        recipientX25519Hex: bob.localNode.x25519PubHex,
        plaintext: 'Cascadia blackout Wire v2 KCI-signed check-in!',
        qosLevel: 1,
      );
      expect(wireHex.length, greaterThan(220));
      expect(wireHex.startsWith('2c000100'), isFalse);

      final decrypted = bob.openDirectMessage(
        senderX25519Hex: alice.localNode.x25519PubHex,
        senderEd25519Hex: alice.localNode.ed25519PubHex,
        wireFrameHex: wireHex,
      );
      expect(
        decrypted,
        equals('Cascadia blackout Wire v2 KCI-signed check-in!'),
      );

      // KCI proof: wrong sender Ed25519 key must be rejected even with matching X25519 DH!
      final imposter = CellFallMeshBridge();
      expect(
        () => bob.openDirectMessage(
          senderX25519Hex: alice.localNode.x25519PubHex,
          senderEd25519Hex: imposter.localNode.ed25519PubHex,
          wireFrameHex: wireHex,
        ),
        throwsStateError,
      );
      imposter.dispose();

      alice.dispose();

      // F-08 & P2-33: Reloading from persisted stateFile restores identical identity AND exact 12-word phrase!
      final aliceRestored =
          MeshLocalStore.loadOrCreateBridge(stateFile: stateFile);
      expect(aliceRestored.localNode.destinationId, equals(originalDest));
      expect(aliceRestored.localNode.x25519PubHex, equals(originalX25519));
      expect(aliceRestored.localNode.transferPhrase, equals(originalPhrase));

      // P2-25: Corrupting an existing state file MUST fail closed with CorruptNodeStateException
      // rather than silently generating a replacement seed!
      corruptFile.writeAsStringSync('{"version":3,"seedHex":"not_hex"}');
      expect(
        () => MeshLocalStore.loadOrCreateBridge(stateFile: corruptFile),
        throwsA(isA<CorruptNodeStateException>()),
      );

      aliceRestored.dispose();
      bob.dispose();
    } finally {
      tmpDir.deleteSync(recursive: true);
    }
  });

  test(
      'UDP mesh rejects unauthenticated datagrams before peer insertion (P2-27), retains DTN outbox until verified DeliveryAckReceipt (P2-09), and blocks relay X25519 MITM key substitution (P2-10, P2-28)',
      () async {
    final aliceBridge = CellFallMeshBridge();
    final bobBridge = CellFallMeshBridge();
    final malloryBridge = CellFallMeshBridge();
    final aliceTransport =
        MeshTransportController(bridge: aliceBridge, localAlias: 'Alice');
    final bobTransport =
        MeshTransportController(bridge: bobBridge, localAlias: 'Bob');

    RawDatagramSocket? attackerSock;
    try {
      final portA = await aliceTransport.startUdpMesh(
        port: 0,
        bindAddress: InternetAddress.loopbackIPv4,
        enableBroadcast: false,
      );
      final portB = await bobTransport.startUdpMesh(
        port: 0,
        bindAddress: InternetAddress.loopbackIPv4,
        enableBroadcast: false,
      );
      expect(portA, greaterThan(0));
      expect(portB, greaterThan(0));

      // P2-27: Blast unauthenticated garbage UDP packets at Alice -> peer table MUST remain 0!
      attackerSock =
          await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      attackerSock.send(
        List<int>.filled(96, 0xAB),
        InternetAddress.loopbackIPv4,
        portA,
      );
      await Future<void>.delayed(const Duration(milliseconds: 60));
      expect(aliceTransport.authenticatedUdpPeerCount, equals(0));

      // Valid signed + 16-bit PoW Announce from Bob authenticates and inserts Bob into Alice's peer table & contacts!
      final bobAnnHex = bobBridge.buildAnnounceHex(alias: 'Bob Peer');
      final bobAnnBytes = <int>[
        for (int i = 0; i < bobAnnHex.length; i += 2)
          int.parse(bobAnnHex.substring(i, i + 2), radix: 16),
      ];
      attackerSock.send(bobAnnBytes, InternetAddress.loopbackIPv4, portA);
      await Future<void>.delayed(const Duration(milliseconds: 80));
      expect(aliceTransport.authenticatedUdpPeerCount, equals(1));
      expect(aliceTransport.contacts.length, equals(1));
      expect(
        aliceTransport.contacts.first.x25519Hex,
        equals(bobBridge.localNode.x25519PubHex.toLowerCase()),
      );

      // P2-10: Compromised relay pushes `mesh_state` attempting to overwrite Bob's `x25519Hex` with Mallory's key!
      aliceTransport.injectRelayWsJsonForTest(jsonEncode(<String, dynamic>{
        'type': 'mesh_state',
        'demoMode': false,
        'channelUtilPct': 5,
        'activeRepeaters': 2,
        'peers': <Map<String, dynamic>>[
          <String, dynamic>{
            'destHex': bobBridge.localNode.destinationId,
            'x25519Hex': malloryBridge.localNode.x25519PubHex,
            'alias': 'MITM Bob',
            'hops': 1,
            'snrDb': 9,
          },
        ],
      }));
      expect(
        aliceTransport.contacts.first.x25519Hex,
        equals(bobBridge.localNode.x25519PubHex.toLowerCase()),
      );
      expect(
        aliceTransport.operatorLog
            .any((l) => l.contains('Blocked X25519 key-substitution')),
        isTrue,
      );

      // Connect bidirectional loopback UDP peers so Bob receives Alice's DM and returns a signed DeliveryAckReceipt!
      aliceTransport.addExplicitUdpPeer(InternetAddress.loopbackIPv4, portB);
      bobTransport.addExplicitUdpPeer(InternetAddress.loopbackIPv4, portA);

      // Seed Alice into Bob's contacts so Bob knows Alice's pinned X25519/Ed25519 identity
      bobTransport.handleInboundWireHex(
        aliceBridge.buildAnnounceHex(alias: 'Alice Peer'),
      );

      // First pause Bob's return path by stopping Bob's UDP socket so we observe ACK-gated outbox retention (P2-09)!
      await bobTransport.stopUdpMesh();
      await aliceTransport.sendDirectMessage(
        peer: aliceTransport.contacts.first,
        rawText: 'Hold in DTN until Bob signs DeliveryAckReceipt',
        seniorMode: false,
      );
      // Even though UDP transmitted >0 bytes, pendingDtnWireHex MUST remain populated until signed ACK!
      expect(aliceTransport.pendingDtnWireHex.length, equals(1));
      final storedWireHex = aliceTransport.pendingDtnWireHex.first;
      final pktId =
          CellFallMeshBridge.extractPacketIdFromWireHex(storedWireHex)!;

      // Forged relay `delivery_ack` from Mallory MUST be rejected and NOT release Alice's outbox!
      final forgedInspect = malloryBridge.inspectFrame(
        wireFrameHex: storedWireHex,
        knownSenderX25519Hex: aliceBridge.localNode.x25519PubHex,
      );
      expect(forgedInspect['isForMe'], isFalse);
      aliceTransport.injectRelayWsJsonForTest(jsonEncode(<String, dynamic>{
        'type': 'delivery_ack',
        'packetId': pktId,
        'recipientHex': bobBridge.localNode.destinationId,
        'receiptHex': '00' * 148,
        'hops': 2,
        'toaMs': 41,
      }));
      expect(aliceTransport.pendingDtnWireHex.length, equals(1));

      // Now Bob processes the frame -> FFI produces Bob's real 148B Ed25519 DeliveryAckReceipt -> releases Alice's outbox!
      final bobInspect = bobBridge.inspectFrame(
        wireFrameHex: storedWireHex,
        knownSenderX25519Hex: aliceBridge.localNode.x25519PubHex,
      );
      expect(bobInspect['decryptedUtf8'],
          equals('Hold in DTN until Bob signs DeliveryAckReceipt'));
      final ackWireHex = bobInspect['ackWireHex'] as String;
      expect(ackWireHex, isNotEmpty);

      aliceTransport.handleInboundWireHex(ackWireHex, transportLabel: 'UDP');
      expect(aliceTransport.pendingDtnWireHex, isEmpty);
    } finally {
      attackerSock?.close();
      await aliceTransport.stopUdpMesh();
      await bobTransport.stopUdpMesh();
      aliceTransport.dispose();
      bobTransport.dispose();
      aliceBridge.dispose();
      bobBridge.dispose();
      malloryBridge.dispose();
    }
  });

  testWidgets(
      'Production Citizen UI boots clean with zero fake demo contacts (F-13), fails closed on corrupt vault (P2-25), and demoMode labels [DEMO] peers',
      (WidgetTester tester) async {
    await tester.pumpWidget(const CellFallApp());

    expect(find.text('CELLFALL™ // EMERGENCY MESH'), findsOneWidget);
    expect(find.byKey(const Key('empty-contacts-card')), findsOneWidget);
    expect(find.textContaining('Maya Lin'), findsNothing);

    // Triage while offline honestly reports Queued in local DTN outbox (F-02)
    await tester.tap(find.byKey(const Key('btn-pub-safe')));
    await tester.pump();
    expect(
      find.textContaining('Queued SOS: "SAFE at current location"'),
      findsAtLeastNWidgets(1),
    );

    // P2-25: Corrupt vault surfaces fail-closed recovery screen instead of silent identity wipe
    await tester.pumpWidget(const CellFallApp(
      initialVaultError: 'Simulated corrupt vault header',
    ));
    await tester.pump();
    expect(find.byKey(const Key('corrupt-vault-title')), findsOneWidget);

    // Demo mode explicitly labels synthetic contacts with [DEMO]
    await tester.pumpWidget(const CellFallApp(demoMode: true));
    await tester.pump();
    expect(find.text('[DEMO] Maya Lin (Family — Verified)'), findsOneWidget);

    await tester.drag(
        find.byKey(const Key('main-scroll-view')), const Offset(0, -320));
    await tester.pump();
    await tester.enterText(
        find.byKey(const Key('dm-input')), 'Checking in from Hawthorne');
    await tester.tap(find.byKey(const Key('dm-send-btn')));
    await tester.pump();
    expect(find.textContaining('Checking in from Hawthorne'),
        findsAtLeastNWidgets(1));

    await tester.drag(
        find.byKey(const Key('main-scroll-view')), const Offset(0, -400));
    await tester.pump();
    expect(find.byKey(const Key('non-911-disclaimer')), findsOneWidget);
  });

  testWidgets(
      'Enabling Senior-First Mode in Settings activates simplified 2-button layout and 2-step SOS guard',
      (WidgetTester tester) async {
    await tester.pumpWidget(const CellFallApp());

    await tester.tap(find.byKey(const Key('btn-appbar-settings')));
    await tester.pump();
    expect(find.text('Senior-First Mode'), findsOneWidget);

    await tester.tap(find.byKey(const Key('switch-senior-mode')));
    await tester.pump();
    expect(find.text('CELLFALL™ // FAMILY RADIO'), findsOneWidget);
    expect(find.text('Senior Mode ON'), findsOneWidget);

    await tester.tap(find.text('Messages & SOS'));
    await tester.pump();

    expect(find.byKey(const Key('btn-im-okay')), findsOneWidget);
    expect(find.byKey(const Key('btn-need-help')), findsOneWidget);
    expect(find.byKey(const Key('btn-pub-hazard')), findsNothing);

    await tester.tap(find.byKey(const Key('btn-need-help')));
    await tester.pump();
    expect(find.textContaining('prevents accidental taps'), findsOneWidget);

    await tester.tap(find.byKey(const Key('btn-confirm-medical')));
    await tester.pump();
    expect(find.textContaining('URGENT MEDICAL HELP NEEDED'),
        findsAtLeastNWidgets(1));
  });
}
