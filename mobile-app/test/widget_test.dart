import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cellfall_mobile/main.dart';
import 'package:cellfall_mobile/mesh_ffi_bridge.dart';

void main() {
  test('Native Rust mesh-ffi Dual-X25519 E2EE roundtrip via dart:ffi', () {
    final alice = CellFallMeshBridge();
    final bob = CellFallMeshBridge();
    expect(alice.localNode.nativeRustBacked, isTrue,
        reason: 'Expected compiled libmesh_ffi.so to load via dart:ffi');
    expect(alice.localNode.brandName, equals('CellFall™'));
    expect(alice.localNode.brandUpper, equals('CELLFALL™'));

    final wireHex = alice.sealDirectMessage(
      recipientDestHex: bob.localNode.destinationId,
      recipientX25519Hex: bob.localNode.x25519PubHex,
      plaintext: 'Cascadia blackout check-in from Flutter FFI!',
      qosLevel: 1,
    );
    expect(wireHex.length, greaterThan(88));

    final decrypted = bob.openDirectMessage(
      senderX25519Hex: alice.localNode.x25519PubHex,
      wireFrameHex: wireHex,
    );
    expect(decrypted, equals('Cascadia blackout check-in from Flutter FFI!'));

    alice.dispose();
    bob.dispose();
  });

  testWidgets('Emergency SOS triage and E2EE messaging UI flow', (WidgetTester tester) async {
    await tester.pumpWidget(const CellFallApp());

    expect(find.text('CELLFALL™ // OFF-GRID MESH'), findsOneWidget);
    expect(find.text('VERIFIED CERT'), findsOneWidget);
    expect(find.text('UNVERIFIED'), findsOneWidget);

    await tester.tap(find.text('I AM SAFE'));
    await tester.pump();
    expect(find.textContaining('Broadcast "I AM SAFE"'), findsOneWidget);

    await tester.enterText(find.byKey(const Key('dm-input')), 'Safe at home with solar repeater');
    await tester.tap(find.byKey(const Key('dm-send-btn')));
    await tester.pump();
    expect(find.textContaining('Safe at home with solar repeater'), findsOneWidget);
  });
}
