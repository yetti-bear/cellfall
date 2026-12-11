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

  testWidgets('Senior-First Simple Family View, 2-step SOS guard, and E2EE messaging',
      (WidgetTester tester) async {
    await tester.pumpWidget(const CellFallApp());

    expect(find.text('CELLFALL™ // FAMILY RADIO'), findsOneWidget);
    expect(find.text('Sarah (Daughter)'), findsOneWidget);
    expect(find.text('David (Son — Out of Town)'), findsOneWidget);

    // 1-tap "I'm Okay" sends reassuring plain-English confirmation
    await tester.tap(find.byKey(const Key('btn-im-okay')));
    await tester.pump();
    expect(find.textContaining('I am OKAY and safe at home.'), findsOneWidget);

    // "I Need Help" opens 2-step accidental-tap confirmation before sending urgent medical alert
    await tester.tap(find.byKey(const Key('btn-need-help')));
    await tester.pump();
    expect(find.textContaining('prevents accidental taps'), findsOneWidget);
    await tester.tap(find.byKey(const Key('btn-confirm-medical')));
    await tester.pump();
    expect(find.textContaining('URGENT MEDICAL HELP NEEDED'), findsOneWidget);

    // Scroll down to message box and send direct message to verified daughter
    await tester.drag(
        find.byKey(const Key('family-scroll-view')), const Offset(0, -320));
    await tester.pump();
    await tester.enterText(
        find.byKey(const Key('dm-input')), 'Safe at home with kitchen radio');
    await tester.tap(find.byKey(const Key('dm-send-btn')));
    await tester.pump();
    expect(
        find.textContaining('Safe at home with kitchen radio'),
        findsAtLeastNWidgets(1));
  });
}
