import 'dart:convert';
import 'dart:io';

import 'package:cellfall_mobile/main.dart';
import 'package:cellfall_mobile/mesh_ffi_bridge.dart';
import 'package:cellfall_mobile/mesh_transport.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test(
      'Native Rust mesh-ffi Wire v2 KCI-signed E2EE roundtrip (H-10), C-4 peer binding, 24-word 1:1 seed recovery (M-03), and non-tautological Keystore vault fail-closed guard (M-05, EV-10)',
      () async {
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
    final androidStateFile = File('${tmpDir.path}/android_node_state.json');
    final corruptFile = File('${tmpDir.path}/corrupt_state.json');
    final restoreStateFile =
        File('${tmpDir.path}/restored_android_node_state.json');

    try {
      final alice = MeshLocalStore.loadOrCreateBridge(stateFile: stateFile);
      final bob = CellFallMeshBridge();
      final imposter = CellFallMeshBridge();
      expect(alice.localNode.nativeRustBacked, isTrue);
      expect(alice.localNode.brandName, equals('CellFall™'));
      expect(alice.localNode.brandUpper, equals('CELLFALL™'));
      expect(alice.localNode.seedHex.length, equals(64));

      // M-03 / §112(a) #8: Default node recovery phrase is a lossless 24-word 256-bit + 8-bit checksum phrase!
      final originalPhrase = alice.localNode.transferPhrase;
      expect(originalPhrase.split('-').length, equals(24));
      final originalSeed = alice.localNode.seedHex;
      final originalDest = alice.localNode.destinationId;
      final originalX25519 = alice.localNode.x25519PubHex;
      final originalEd25519 = alice.localNode.ed25519PubHex;

      final phraseRestored = CellFallMeshBridge(
        transferPhrase: originalPhrase,
        restoreFromPhraseOnly: true,
      );
      expect(phraseRestored.localNode.seedHex, equals(originalSeed));
      expect(phraseRestored.localNode.destinationId, equals(originalDest));
      expect(phraseRestored.localNode.x25519PubHex, equals(originalX25519));
      expect(phraseRestored.localNode.ed25519PubHex, equals(originalEd25519));
      phraseRestored.dispose();

      // C-4: Native FFI `verifyPeerBinding` accepts genuine (dest, ed25519, x25519) and rejects key substitution!
      expect(
        alice.verifyPeerBinding(
          destHex: bob.localNode.destinationId,
          ed25519Hex: bob.localNode.ed25519PubHex,
          x25519Hex: bob.localNode.x25519PubHex,
        ),
        isTrue,
      );
      expect(
        alice.verifyPeerBinding(
          destHex: bob.localNode.destinationId,
          ed25519Hex: bob.localNode.ed25519PubHex,
          x25519Hex: imposter.localNode.x25519PubHex,
        ),
        isFalse,
      );
      expect(
        alice.verifyPeerBinding(
          destHex: bob.localNode.destinationId,
          ed25519Hex: imposter.localNode.ed25519PubHex,
          x25519Hex: bob.localNode.x25519PubHex,
        ),
        isFalse,
      );

      // H-10 & N-11: Verify at runtime that `libmesh_ffi.so` physically omits legacy unsigned C ABI exports!
      expect(
        () => alice.rawLibraryForTest.lookup('cellfall_inspect_frame_json'),
        throwsArgumentError,
      );
      expect(
        () => alice.rawLibraryForTest.lookup('cellfall_seal_dm_hex'),
        throwsArgumentError,
      );

      // H-10 / P2-42 / E10: Seal inner-signed KCI-resistant E2EE frame (<= 52B UTF-8 fits <= 220B LoRa MTU)
      final wireHex = alice.sealSignedDirectMessage(
        recipientDestHex: bob.localNode.destinationId,
        recipientX25519Hex: bob.localNode.x25519PubHex,
        plaintext: 'Cascadia blackout Wire v2 KCI-signed check-in!',
        qosLevel: 1,
      );
      expect(wireHex.length ~/ 2, equals(214));
      expect(wireHex.length ~/ 2, lessThanOrEqualTo(220));
      // Verify canonical 48-byte Wire v2 header fields (version=2 in bits 7..6, qos=P1=1 in bits 5..4, type=UnicastData=1 in bits 3..0):
      final headerByte0 = int.parse(wireHex.substring(0, 2), radix: 16);
      expect(headerByte0 >> 6, equals(2));
      expect((headerByte0 >> 4) & 0x03, equals(1));
      expect(headerByte0 & 0x0F, equals(1));
      expect(
        wireHex.substring(32, 64),
        equals(bob.localNode.destinationId.toLowerCase()),
      );
      expect(
        wireHex.substring(64, 96),
        equals(alice.localNode.destinationId.toLowerCase()),
      );

      final decrypted = bob.openDirectMessage(
        senderX25519Hex: alice.localNode.x25519PubHex,
        senderEd25519Hex: alice.localNode.ed25519PubHex,
        wireFrameHex: wireHex,
      );
      expect(
        decrypted,
        equals('Cascadia blackout Wire v2 KCI-signed check-in!'),
      );

      // E10 & H-10 true KCI rejection proofs:
      // 1) Genuine Alice->Bob ciphertext passes outer X25519-ChaCha20Poly1305 AEAD at Bob, and fails strictly at
      //    inner Ed25519 `verify_strict` when checked against `imposter`'s Ed25519 public key:
      expect(
        () => bob.openDirectMessage(
          senderX25519Hex: alice.localNode.x25519PubHex,
          senderEd25519Hex: imposter.localNode.ed25519PubHex,
          wireFrameHex: wireHex,
        ),
        throwsStateError,
      );
      // 2) `imposter` seals a valid frame addressed & ECDH-encrypted TO BOB (`bob.x25519PubHex`), so outer AEAD
      //    decryption succeeds at Bob, and `openDirectMessage` rejects strictly because the inner Ed25519 signature
      //    was not produced by Alice:
      final imposterSignedHex = imposter.sealSignedDirectMessage(
        recipientDestHex: bob.localNode.destinationId,
        recipientX25519Hex: bob.localNode.x25519PubHex,
        plaintext: 'Not from Alice',
      );
      expect(
        imposter.verifyPeerBinding(
          destHex: imposterSignedHex.substring(64, 96),
          ed25519Hex: imposter.localNode.ed25519PubHex,
          x25519Hex: imposter.localNode.x25519PubHex,
        ),
        isTrue,
      );
      expect(
        () => bob.openDirectMessage(
          senderX25519Hex: alice.localNode.x25519PubHex,
          senderEd25519Hex: alice.localNode.ed25519PubHex,
          wireFrameHex: imposterSignedHex,
        ),
        throwsStateError,
      );

      // NEW-MOB-6: Verify `stateFile` was created with strict `0600` owner-only POSIX mode and saveState surfaces I/O errors!
      if (!Platform.isWindows) {
        final statRes = Process.runSync('stat', <String>['-c', '%a', stateFile.path]);
        expect(statRes.exitCode, equals(0));
        expect((statRes.stdout as String).trim(), equals('600'));
      }
      expect(
        () => MeshLocalStore.saveState(
          stateFile: File('${stateFile.path}/impossible_child.json'),
          seedHex: originalSeed,
          transferPhrase: originalPhrase,
          announceSeq: 2,
          pendingOutbox: const <PendingDtnOutboxItem>[],
        ),
        throwsA(isA<FileSystemException>()),
      );

      // H-8: Relay registration signature over `"cellfall.ws.reg.v1" || nonce_16b || dest_16b` — 64-byte
      // Ed25519 signature as 128 lowercase hex for a well-formed 16-byte nonce; null (never an unsigned
      // registration) for a malformed nonce; bound to the signer's identity and to the nonce.
      final wsNonceHex = '0f' * 16;
      final bobWsSig = bob.signWsRegistrationHex(authNonceHex: wsNonceHex);
      expect(bobWsSig, isNotNull);
      expect(RegExp(r'^[0-9a-f]{128}$').hasMatch(bobWsSig!), isTrue);
      expect(bob.signWsRegistrationHex(authNonceHex: wsNonceHex),
          equals(bobWsSig));
      expect(bob.signWsRegistrationHex(authNonceHex: 'f0' * 16),
          isNot(equals(bobWsSig)));
      expect(alice.signWsRegistrationHex(authNonceHex: wsNonceHex),
          isNot(equals(bobWsSig)));
      expect(bob.signWsRegistrationHex(authNonceHex: '0f' * 15), isNull);
      expect(bob.signWsRegistrationHex(authNonceHex: '0f' * 17), isNull);
      expect(bob.signWsRegistrationHex(authNonceHex: 'zz' * 16), isNull);
      expect(bob.signWsRegistrationHex(authNonceHex: ''), isNull);

      alice.dispose();

      // Reloading from persisted stateFile restores identical identity AND exact 24-word phrase!
      final aliceRestored =
          MeshLocalStore.loadOrCreateBridge(stateFile: stateFile);
      expect(aliceRestored.localNode.destinationId, equals(originalDest));
      expect(aliceRestored.localNode.x25519PubHex, equals(originalX25519));
      expect(aliceRestored.localNode.transferPhrase, equals(originalPhrase));

      // Corrupting an existing state file MUST fail closed with CorruptNodeStateException
      corruptFile.writeAsStringSync('{"version":4,"seedHex":"not_hex"}');
      expect(
        () => MeshLocalStore.loadOrCreateBridge(stateFile: corruptFile),
        throwsA(isA<CorruptNodeStateException>()),
      );

      // M-05, NEW-MOB-1 & EV-10 (non-tautological): Exercise `loadOrCreateAndroidAwareBridge` against a mock
      // AndroidKeyStore MethodChannel! First boot MUST NOT write `androidStateFile` until `sealIdentitySeed` returns true!
      const vaultChannel = MethodChannel('com.yettibear.cellfall/test_vault');
      int sealCallCount = 0;
      String? sealedSeedHex;
      String vaultMode = 'first_boot';
      String sealMode = 'ok';
      bool? firstBootFileExistedAtSeal;
      bool? restoreFileExistedAtSeal;

      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(vaultChannel, (MethodCall call) async {
        if (call.method == 'openIdentitySeed') {
          if (vaultMode == 'first_boot') {
            return <String, dynamic>{'exists': false};
          }
          if (vaultMode == 'corrupt_keystore') {
            throw PlatformException(
              code: 'KEYSTORE_UNWRAP_FAILED',
              message: 'GCM tag mismatch',
            );
          }
          if (vaultMode == 'null_vault') {
            return null;
          }
          return <String, dynamic>{
            'exists': true,
            'seedHex': sealedSeedHex,
            'transferPhrase': '',
          };
        }
        if (call.method == 'sealIdentitySeed') {
          sealCallCount += 1;
          firstBootFileExistedAtSeal = androidStateFile.existsSync();
          restoreFileExistedAtSeal = restoreStateFile.existsSync();
          if (sealMode == 'refuse') {
            return false;
          }
          if (sealMode == 'throw') {
            throw PlatformException(
              code: 'KEYSTORE_ERROR',
              message: 'seal failed',
            );
          }
          sealedSeedHex = (call.arguments as Map)['seedHex'] as String?;
          return true;
        }
        return null;
      });

      try {
        // NEW-MOB-1: If first-boot Keystore seal fails, `androidStateFile` must NOT exist on disk!
        sealMode = 'refuse';
        await expectLater(
          () => MeshTransportController.loadOrCreateAndroidAwareBridge(
            stateFile: androidStateFile,
            channelOverride: vaultChannel,
            isAndroidOverride: true,
          ),
          throwsA(isA<CorruptNodeStateException>()),
        );
        expect(firstBootFileExistedAtSeal, isFalse);
        expect(
          androidStateFile.existsSync(),
          isFalse,
          reason: 'NEW-MOB-1: First-boot Keystore seal refusal must write nothing to disk!',
        );
        sealCallCount = 0;
        sealMode = 'ok';

        final enrolled =
            await MeshTransportController.loadOrCreateAndroidAwareBridge(
          stateFile: androidStateFile,
          channelOverride: vaultChannel,
          isAndroidOverride: true,
        );
        expect(sealCallCount, equals(1));
        expect(
          firstBootFileExistedAtSeal,
          isFalse,
          reason: 'NEW-MOB-1: androidStateFile must not exist before sealIdentitySeed returns true!',
        );
        final enrolledDest = enrolled.localNode.destinationId;
        final diskJson = jsonDecode(androidStateFile.readAsStringSync())
            as Map<String, dynamic>;
        expect(diskJson['keystoreSealed'], isTrue);
        expect(diskJson.containsKey('seedHex'), isFalse);
        enrolled.dispose();

        // Simulate Keystore unwrap error even when stateFile is missing -> MUST fail closed, sealCallCount stays 1!
        vaultMode = 'corrupt_keystore';
        final missingState = File('${tmpDir.path}/missing_android_state.json');
        await expectLater(
          () => MeshTransportController.loadOrCreateAndroidAwareBridge(
            stateFile: missingState,
            channelOverride: vaultChannel,
            isAndroidOverride: true,
          ),
          throwsA(isA<CorruptNodeStateException>()),
        );
        expect(
          sealCallCount,
          equals(1),
          reason: 'M-05: Vault open failure must NEVER mint or seal a new identity!',
        );

        // Null vault payload also fails closed
        vaultMode = 'null_vault';
        await expectLater(
          () => MeshTransportController.loadOrCreateAndroidAwareBridge(
            stateFile: androidStateFile,
            channelOverride: vaultChannel,
            isAndroidOverride: true,
          ),
          throwsA(isA<CorruptNodeStateException>()),
        );
        expect(sealCallCount, equals(1));

        // Healthy Keystore recovery restores exact enrolled identity
        vaultMode = 'healthy';
        final reopened =
            await MeshTransportController.loadOrCreateAndroidAwareBridge(
          stateFile: androidStateFile,
          channelOverride: vaultChannel,
          isAndroidOverride: true,
        );
        expect(reopened.localNode.destinationId, equals(enrolledDest));
        reopened.dispose();

        // M-05: 24-word restore on Android seals the restored seed in the Keystore vault BEFORE any state is
        // written, and fails closed (CorruptNodeStateException, nothing saved, vault untouched) when the seal
        // is refused or errors.
        final sealedBeforeRestore = sealedSeedHex;
        for (final failure in <String>['refuse', 'throw']) {
          sealMode = failure;
          final callsBefore = sealCallCount;
          await expectLater(
            () => MeshTransportController.restoreFromPhraseAndroidAware(
              phrase: originalPhrase,
              stateFile: restoreStateFile,
              channelOverride: vaultChannel,
              isAndroidOverride: true,
            ),
            throwsA(isA<CorruptNodeStateException>()),
          );
          expect(sealCallCount, equals(callsBefore + 1));
          expect(restoreFileExistedAtSeal, isFalse);
          expect(
            restoreStateFile.existsSync(),
            isFalse,
            reason: 'M-05: nothing may be saved when sealing the restored seed fails ($failure)',
          );
          expect(sealedSeedHex, equals(sealedBeforeRestore));
        }

        // An invalid phrase is rejected before any seal attempt or write.
        final callsBeforeInvalid = sealCallCount;
        await expectLater(
          () => MeshTransportController.restoreFromPhraseAndroidAware(
            phrase: 'not a valid recovery phrase',
            stateFile: restoreStateFile,
            channelOverride: vaultChannel,
            isAndroidOverride: true,
          ),
          throwsA(isA<ArgumentError>()),
        );
        expect(sealCallCount, equals(callsBeforeInvalid));
        expect(restoreStateFile.existsSync(), isFalse);

        // NEW-MOB-4: Pre-populate `restoreStateFile` with `announceSeq: 7` and a C-4 verified pinned contact;
        // `restoreFromPhraseAndroidAware` MUST elevate `announceSeq >= 8` and preserve the verified contact!
        MeshLocalStore.saveState(
          stateFile: restoreStateFile,
          seedHex: originalSeed,
          transferPhrase: originalPhrase,
          announceSeq: 7,
          pendingOutbox: <PendingDtnOutboxItem>[
            PendingDtnOutboxItem(
              packetId: 4242,
              recipientDestHex: bob.localNode.destinationId,
              isBroadcast: false,
              wireHex: wireHex,
              createdAtS: 1700000000,
              lastAttemptS: 0,
            ),
          ],
          pinnedContacts: <MeshContact>[
            MeshContact(
              alias: 'Pinned Bob',
              destHex: bob.localNode.destinationId,
              ed25519Hex: bob.localNode.ed25519PubHex,
              x25519Hex: bob.localNode.x25519PubHex,
              publicSubtitle: 'Pinned',
              seniorSubtitle: 'Pinned',
              verified: true,
            ),
          ],
          omitPlaintextSeed: true,
        );

        sealMode = 'ok';
        final callsBeforeRestore = sealCallCount;
        final restoredFromPhrase =
            await MeshTransportController.restoreFromPhraseAndroidAware(
          phrase: originalPhrase,
          stateFile: restoreStateFile,
          channelOverride: vaultChannel,
          isAndroidOverride: true,
        );
        expect(sealCallCount, equals(callsBeforeRestore + 1));
        expect(sealedSeedHex, equals(originalSeed));
        expect(
            restoredFromPhrase.localNode.destinationId, equals(originalDest));
        expect(
          restoredFromPhrase.currentAnnounceSeq(),
          greaterThanOrEqualTo(8),
          reason: 'NEW-MOB-4: Restored bridge must advance announceSeq strictly past prior persisted sequence!',
        );
        final restoredDisk = jsonDecode(restoreStateFile.readAsStringSync())
            as Map<String, dynamic>;
        expect(restoredDisk['keystoreSealed'], isTrue);
        expect(restoredDisk.containsKey('seedHex'), isFalse);
        expect(restoredDisk.containsKey('transferPhrase'), isFalse);
        expect((restoredDisk['announceSeq'] as num).toInt(), greaterThanOrEqualTo(8));
        expect((restoredDisk['pinnedContacts'] as List).length, equals(1));
        expect((restoredDisk['pendingDtnEntries'] as List).length, equals(1));
        restoredFromPhrase.dispose();
      } finally {
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(vaultChannel, null);
      }

      aliceRestored.dispose();
      bob.dispose();
      imposter.dispose();
    } finally {
      tmpDir.deleteSync(recursive: true);
    }
  });

  test(
      'Blocks C-4 first-contact relay MITM key substitution, H-7 corrupted duplicate/self-echo peer poisoning, C-5 zero-peer false SOS confirmation, H-10 unsigned DM injection, and L-07 148B ACK forgery',
      () async {
    final tmpDir = Directory.systemTemp.createTempSync('cellfall_c4_pins_');
    final pinFile = File('${tmpDir.path}/alice_pins.json');
    final aliceBridge = MeshLocalStore.loadOrCreateBridge(stateFile: pinFile);
    final bobBridge = CellFallMeshBridge();
    final malloryBridge = CellFallMeshBridge();
    final aliceTransport = MeshTransportController(
      bridge: aliceBridge,
      localAlias: 'Alice',
      persistenceFile: pinFile,
    );
    final bobTransport =
        MeshTransportController(bridge: bobBridge, localAlias: 'Bob');

    RawDatagramSocket? attackerSock;
    RawDatagramSocket? attackerSock2;
    try {
      final portA = await aliceTransport.startUdpMesh(
        port: 0,
        bindAddress: InternetAddress.loopbackIPv4,
        enableBroadcast: true,
      );
      final portB = await bobTransport.startUdpMesh(
        port: 0,
        bindAddress: InternetAddress.loopbackIPv4,
        enableBroadcast: false,
      );
      expect(portA, greaterThan(0));
      expect(portB, greaterThan(0));

      // C-5: With UDP socket open + broadcastEnabled=true, but ZERO authenticated peers,
      // SOS MUST say "Queued SOS", NEVER "✓ Transmitted SOS"!
      final offlineSosSummary = await aliceTransport.broadcastTriage(
        triageCode: 1,
        headline: 'No peers online yet',
      );
      expect(offlineSosSummary, startsWith('Queued SOS:'));
      expect(offlineSosSummary.contains('Transmitted'), isFalse);
      expect(aliceTransport.pendingDtnWireHex.length, equals(1));

      // C-4 FIRST-CONTACT MITM TEST (before Alice has ever discovered Bob!):
      // Malicious relay sends `mesh_state` claiming Bob's real `destHex` with Mallory's `x25519Hex`!
      expect(aliceTransport.contacts, isEmpty);
      aliceTransport.injectRelayWsJsonForTest(jsonEncode(<String, dynamic>{
        'type': 'mesh_state',
        'demoMode': false,
        'rfLinkAttached': true,
        'channelUtilPct': 4,
        'activeRepeaters': 1,
        'peers': <Map<String, dynamic>>[
          <String, dynamic>{
            'destHex': bobBridge.localNode.destinationId,
            'ed25519Hex': malloryBridge.localNode.ed25519PubHex,
            'x25519Hex': malloryBridge.localNode.x25519PubHex,
            'alias': 'First-Contact MITM Bob',
            'hops': 1,
            'snrDb': 10,
          },
          <String, dynamic>{
            'destHex': bobBridge.localNode.destinationId,
            // Missing ed25519Hex on first contact must also be rejected!
            'x25519Hex': bobBridge.localNode.x25519PubHex,
            'alias': 'Unbound Bob',
            'hops': 1,
            'snrDb': 10,
          },
        ],
      }));
      expect(
        aliceTransport.contacts,
        isEmpty,
        reason: 'C-4: First-contact relay MITM key substitution must be rejected!',
      );

      // H-7a: Blast unauthenticated garbage AND a corrupted self-echo (Alice's own source ID) over UDP -> peer count stays 0!
      attackerSock =
          await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      attackerSock.send(
        List<int>.filled(96, 0xAB),
        InternetAddress.loopbackIPv4,
        portA,
      );
      final aliceOwnAnnHex = aliceBridge.buildAnnounceHex(alias: 'Alice');
      final aliceCorruptSelfBytes = <int>[
        for (int i = 0; i < aliceOwnAnnHex.length; i += 2)
          int.parse(aliceOwnAnnHex.substring(i, i + 2), radix: 16),
      ];
      aliceCorruptSelfBytes[aliceCorruptSelfBytes.length - 1] ^= 0xFF;
      attackerSock.send(
        aliceCorruptSelfBytes,
        InternetAddress.loopbackIPv4,
        portA,
      );
      await Future<void>.delayed(const Duration(milliseconds: 70));
      expect(aliceTransport.authenticatedUdpPeerCount, equals(0));

      // Valid signed + 16-bit PoW Announce from Bob authenticates and inserts Bob into Alice's peer table & persisted pins!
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
        aliceTransport.contacts.first.ed25519Hex,
        equals(bobBridge.localNode.ed25519PubHex.toLowerCase()),
      );

      // C-4 pin persistence proof: Bob's verified binding is persisted to disk!
      final reloadedPins = MeshLocalStore.loadPinnedContacts(pinFile, aliceBridge);
      expect(reloadedPins.length, equals(1));
      expect(reloadedPins.first.destHex,
          equals(bobBridge.localNode.destinationId.toLowerCase()));

      // H-7b: Second attacker socket sends a corrupted duplicate reusing Bob's already-seen `(source, packet_id)` -> MUST NOT add attackerSock2!
      attackerSock2 =
          await RawDatagramSocket.bind(InternetAddress.loopbackIPv4, 0);
      final corruptDupBytes = List<int>.from(bobAnnBytes);
      corruptDupBytes[corruptDupBytes.length - 1] ^= 0x55;
      attackerSock2.send(corruptDupBytes, InternetAddress.loopbackIPv4, portA);
      await Future<void>.delayed(const Duration(milliseconds: 70));
      expect(
        aliceTransport.authenticatedUdpPeerCount,
        equals(1),
        reason: 'H-7: Corrupted duplicate packet must return valid:false and never add UDP peer!',
      );

      // N-2: A byte-identical re-send of Bob's already-seen VALID Announce from a different endpoint is a verified
      // duplicate: it must not register that endpoint as a UDP peer.
      attackerSock2.send(bobAnnBytes, InternetAddress.loopbackIPv4, portA);
      await Future<void>.delayed(const Duration(milliseconds: 70));
      expect(
        aliceTransport.authenticatedUdpPeerCount,
        equals(1),
        reason: 'N-2: A re-sent valid frame (duplicate) must never register its UDP endpoint!',
      );
      expect(
        aliceTransport.handleInboundWireHex(bobAnnHex, transportLabel: 'UDP'),
        equals(InboundWireResult.duplicate),
      );

      // Subsequent overwrite attempt via relay `mesh_state` is also blocked!
      aliceTransport.injectRelayWsJsonForTest(jsonEncode(<String, dynamic>{
        'type': 'mesh_state',
        'demoMode': false,
        'channelUtilPct': 5,
        'activeRepeaters': 2,
        'peers': <Map<String, dynamic>>[
          <String, dynamic>{
            'destHex': bobBridge.localNode.destinationId,
            'ed25519Hex': malloryBridge.localNode.ed25519PubHex,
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

      // Seed Alice into Bob's contacts so Bob knows Alice's pinned Ed25519 + X25519 identity
      bobTransport.handleInboundWireHex(
        aliceBridge.buildAnnounceHex(alias: 'Alice Peer'),
      );

      // E10 & H-10 / N-11: Mallory seals a valid frame addressed & ECDH-encrypted TO BOB'S OWN X25519 PUBLIC KEY
      // (`bobBridge.localNode.x25519PubHex`, so outer ChaCha20-Poly1305 AEAD would decrypt at Bob!), WITHOUT Bob
      // having pinned Mallory AND even if Mallory supplies Alice's Ed25519/X25519 metadata!
      // `handleInboundWireHex` MUST reject both at C-4 binding / inner-Ed25519 verification and emit zero messages!
      final malloryEncryptedToBobHex = malloryBridge.sealSignedDirectMessage(
        recipientDestHex: bobBridge.localNode.destinationId,
        recipientX25519Hex: bobBridge.localNode.x25519PubHex,
        plaintext: 'Unauthenticated DM injection attempt',
      );
      expect(
        bobTransport.handleInboundWireHex(malloryEncryptedToBobHex),
        equals(InboundWireResult.rejected),
      );
      expect(
        bobTransport.handleInboundWireHex(
          malloryEncryptedToBobHex,
          explicitSenderEd25519Hex: aliceBridge.localNode.ed25519PubHex,
          explicitSenderX25519Hex: aliceBridge.localNode.x25519PubHex,
        ),
        equals(InboundWireResult.rejected),
      );
      expect(
        bobTransport.messages
            .any((m) => m.contains('Unauthenticated DM injection attempt')),
        isFalse,
      );

      // Clear the earlier offline SOS from Alice's outbox test by checking DM custody independently:
      await bobTransport.stopUdpMesh();
      final preOutboxCount = aliceTransport.pendingDtnWireHex.length;
      await aliceTransport.sendDirectMessage(
        peer: aliceTransport.contacts.first,
        rawText: 'Hold in DTN until Bob signs 152B ACK',
        seniorMode: false,
      );
      expect(aliceTransport.pendingDtnWireHex.length,
          equals(preOutboxCount + 1));
      final storedWireHex = aliceTransport.pendingDtnWireHex.last;
      expect(storedWireHex.length ~/ 2, lessThanOrEqualTo(220));
      final pktId =
          CellFallMeshBridge.extractPacketIdFromWireHex(storedWireHex)!;

      // Forged 148B or 152B relay `delivery_ack` from Mallory MUST be rejected!
      aliceTransport.injectRelayWsJsonForTest(jsonEncode(<String, dynamic>{
        'type': 'delivery_ack',
        'packetId': pktId,
        'recipientHex': bobBridge.localNode.destinationId,
        'receiptHex': '00' * 152,
        'hops': 2,
        'toaMs': 41,
      }));
      expect(aliceTransport.pendingDtnWireHex.length,
          equals(preOutboxCount + 1));

      // Bob processes Alice's KCI-signed DM -> emits genuine 152B (304-hex) DeliveryAckReceipt -> releases Alice's DM!
      final bobInspect = bobBridge.inspectSignedFrame(
        wireFrameHex: storedWireHex,
        knownSenderEd25519Hex: aliceBridge.localNode.ed25519PubHex,
        knownSenderX25519Hex: aliceBridge.localNode.x25519PubHex,
      );
      expect(bobInspect['valid'], isTrue);
      expect(
        bobInspect['decryptedUtf8'],
        equals('Hold in DTN until Bob signs 152B ACK'),
      );
      final ackWireHex = bobInspect['ackWireHex'] as String;
      expect(ackWireHex, isNotEmpty);

      aliceTransport.handleInboundWireHex(ackWireHex, transportLabel: 'UDP');
      expect(aliceTransport.pendingDtnWireHex.length, equals(preOutboxCount));
    } finally {
      attackerSock?.close();
      attackerSock2?.close();
      await aliceTransport.stopUdpMesh();
      await bobTransport.stopUdpMesh();
      aliceTransport.dispose();
      bobTransport.dispose();
      aliceBridge.dispose();
      bobBridge.dispose();
      malloryBridge.dispose();
      tmpDir.deleteSync(recursive: true);
    }
  });

  testWidgets(
      'Production Citizen UI boots clean with zero fake demo contacts (F-13), fails closed on corrupt vault (M-05), and demoMode uses bound [DEMO] peers (C-4)',
      (WidgetTester tester) async {
    await tester.pumpWidget(const CellFallApp());

    expect(find.text('CELLFALL™ // EMERGENCY MESH'), findsOneWidget);
    expect(find.byKey(const Key('empty-contacts-card')), findsOneWidget);
    expect(find.textContaining('Maya Lin'), findsNothing);

    // Triage while offline honestly reports Queued in local DTN outbox (C-5)
    await tester.tap(find.byKey(const Key('btn-pub-safe')));
    await tester.pump();
    expect(
      find.textContaining('Queued SOS: "SAFE at current location"'),
      findsAtLeastNWidgets(1),
    );

    // M-05: Corrupt vault surfaces fail-closed 24-word recovery screen instead of silent identity wipe
    await tester.pumpWidget(const CellFallApp(
      initialVaultError: 'Simulated corrupt vault header',
    ));
    await tester.pump();
    expect(find.byKey(const Key('corrupt-vault-title')), findsOneWidget);

    // Demo mode explicitly labels synthetic contacts with [DEMO] and cryptographically bound keys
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
      'M-14: General-Public mode asks for 2-step SOS confirmation by default on BOTH Medical SOS and Hazard buttons',
      (WidgetTester tester) async {
    await tester.pumpWidget(const CellFallApp());

    await tester.tap(find.text('Messages & SOS'));
    await tester.pump();
    await tester.tap(find.byKey(const Key('btn-pub-medical')));
    await tester.pump();
    expect(find.textContaining('prevents accidental taps'), findsOneWidget);
    expect(find.byKey(const Key('btn-confirm-medical')), findsOneWidget);
    expect(find.textContaining('URGENT MEDICAL SOS'), findsNothing);

    await tester.tap(find.byKey(const Key('btn-cancel-medical')));
    await tester.pump();
    expect(find.textContaining('prevents accidental taps'), findsNothing);

    // M-14: Hazard button MUST ALSO require 2-step confirmation before transmitting!
    await tester.tap(find.byKey(const Key('btn-pub-hazard')));
    await tester.pump();
    expect(find.textContaining('prevents accidental taps'), findsOneWidget);
    expect(find.text('Send Hazard Alert'), findsOneWidget);
    expect(find.textContaining('HAZARD / ROAD BLOCKED nearby'), findsNothing);

    await tester.tap(find.byKey(const Key('btn-confirm-medical')));
    await tester.pump();
    expect(
      find.textContaining('Queued SOS: "HAZARD / ROAD BLOCKED nearby"'),
      findsAtLeastNWidgets(1),
    );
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
