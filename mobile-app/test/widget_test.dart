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

  testWidgets(
      'General-Public Citizen UI boots by default with 4-way triage and E2EE messaging',
      (WidgetTester tester) async {
    await tester.pumpWidget(const CellFallApp());

    // Default launch is General-Public Citizen Mode (not Senior Mode)
    expect(find.text('CELLFALL™ // EMERGENCY MESH'), findsOneWidget);
    expect(find.byKey(const Key('btn-pub-safe')), findsOneWidget);
    expect(find.byKey(const Key('btn-pub-medical')), findsOneWidget);
    expect(find.byKey(const Key('btn-pub-hazard')), findsOneWidget);
    expect(find.byKey(const Key('btn-pub-shelter')), findsOneWidget);
    expect(find.text('Maya Lin (Family — Verified)'), findsOneWidget);

    await tester.tap(find.byKey(const Key('btn-pub-safe')));
    await tester.pump();
    expect(find.textContaining('SAFE at current location'),
        findsAtLeastNWidgets(1));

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

    // Open Settings via AppBar gear icon and enable Senior-First Mode
    await tester.tap(find.byKey(const Key('btn-appbar-settings')));
    await tester.pump();
    expect(find.text('Senior-First Mode'), findsOneWidget);

    await tester.tap(find.byKey(const Key('switch-senior-mode')));
    await tester.pump();
    expect(find.text('CELLFALL™ // FAMILY RADIO'), findsOneWidget);
    expect(find.text('Senior Mode ON'), findsOneWidget);

    // Return to Messages & SOS tab and verify simplified 2-button layout + 2-step accidental-tap guard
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
