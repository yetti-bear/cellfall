import 'dart:io';

import 'package:cellfall_mobile/main.dart';
import 'package:cellfall_mobile/mesh_ffi_bridge.dart';
import 'package:cellfall_mobile/mesh_transport.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
      'Native Rust mesh-ffi Wire v2 E2EE roundtrip, fail-closed library check (F-01), and seed persistence (F-08)',
      () {
    // F-01: Must fail closed with StateError if native libmesh_ffi.so is unavailable (zero plaintext fallback)
    expect(
      () => CellFallMeshBridge(
        explicitLibraryPath: '/nonexistent/libmesh_ffi.so',
        allowCandidateFallback: false,
      ),
      throwsStateError,
    );

    final tmpDir = Directory.systemTemp.createTempSync('cellfall_persist_test_');
    final stateFile = File('${tmpDir.path}/node_state.json');

    try {
      final alice = MeshLocalStore.loadOrCreateBridge(stateFile: stateFile);
      final bob = CellFallMeshBridge();
      expect(alice.localNode.nativeRustBacked, isTrue);
      expect(alice.localNode.brandName, equals('CellFall™'));
      expect(alice.localNode.brandUpper, equals('CELLFALL™'));
      expect(alice.localNode.seedHex.length, equals(64));
      expect(alice.localNode.transferPhrase.split('-').length, equals(12));

      final originalDest = alice.localNode.destinationId;
      final originalX25519 = alice.localNode.x25519PubHex;

      final wireHex = alice.sealDirectMessage(
        recipientDestHex: bob.localNode.destinationId,
        recipientX25519Hex: bob.localNode.x25519PubHex,
        plaintext: 'Cascadia blackout Wire v2 check-in from Flutter FFI!',
        qosLevel: 1,
      );
      // Wire v2 header is 48 bytes (96 hex chars) + 48B Dual-X25519 AEAD + 4B PoW + ciphertext
      expect(wireHex.length, greaterThan(192));
      expect(wireHex.startsWith('2c000100'), isFalse);

      final decrypted = bob.openDirectMessage(
        senderX25519Hex: alice.localNode.x25519PubHex,
        wireFrameHex: wireHex,
      );
      expect(
        decrypted,
        equals('Cascadia blackout Wire v2 check-in from Flutter FFI!'),
      );

      alice.dispose();

      // F-08: Reloading from persisted stateFile restores identical cryptographic identity!
      final aliceRestored =
          MeshLocalStore.loadOrCreateBridge(stateFile: stateFile);
      expect(aliceRestored.localNode.destinationId, equals(originalDest));
      expect(aliceRestored.localNode.x25519PubHex, equals(originalX25519));

      aliceRestored.dispose();
      bob.dispose();
    } finally {
      tmpDir.deleteSync(recursive: true);
    }
  });

  testWidgets(
      'Production Citizen UI boots clean with zero fake demo contacts (F-13), while demoMode labels [DEMO] peers',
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
