import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _NodeNewNative = ffi.Pointer<ffi.Void> Function();
typedef _NodeFromPhraseNative = ffi.Pointer<ffi.Void> Function(ffi.Pointer<Utf8>);
typedef _NodeFromSeedAndPhraseNative = ffi.Pointer<ffi.Void> Function(
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Uint32,
);
typedef _NodeFromSeedAndPhraseDart = ffi.Pointer<ffi.Void> Function(
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  int,
);
typedef _NodeFreeNative = ffi.Void Function(ffi.Pointer<ffi.Void>);
typedef _NodeFreeDart = void Function(ffi.Pointer<ffi.Void>);
typedef _NodeInfoNative = ffi.Pointer<Utf8> Function(ffi.Pointer<ffi.Void>);
typedef _StrFreeNative = ffi.Void Function(ffi.Pointer<Utf8>);
typedef _StrFreeDart = void Function(ffi.Pointer<Utf8>);

typedef _SealDmNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Uint8,
);
typedef _SealDmDart = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  int,
);

typedef _OpenSignedDmNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
);

typedef _BuildAnnounceNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
  ffi.Pointer<Utf8>,
  ffi.Uint8,
);
typedef _BuildAnnounceDart = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
  ffi.Pointer<Utf8>,
  int,
);

typedef _BuildSosNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
  ffi.Uint8,
  ffi.Int32,
  ffi.Int32,
  ffi.Uint8,
  ffi.Pointer<Utf8>,
);
typedef _BuildSosDart = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
  int,
  int,
  int,
  int,
  ffi.Pointer<Utf8>,
);

typedef _BuildCustodySyncNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
);

typedef _InspectSignedFrameNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
);

typedef _VerifyPeerBindingNative = ffi.Int32 Function(
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
);
typedef _VerifyPeerBindingDart = int Function(
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
);

typedef _SignSmsRelayNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
);

/// `char *cellfall_sign_ws_registration_hex(const FfiNodeHandle *handle, const char *nonce_hex)` (`H-8`).
typedef _SignWsRegistrationNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
  ffi.Pointer<Utf8>,
);

typedef _VerifyBulletinNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
);

typedef _VerifyDeliveryAckNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
);

const String kBrandName = 'CellFall™';
const String kBrandUpper = 'CELLFALL™';
const String kDefaultBleServiceUuid = 'cf110001-9150-4e58-8e2e-ce11fa110001';
const String kDefaultBleWriteCharUuid = 'cf110002-9150-4e58-8e2e-ce11fa110001';
const String kDefaultBleNotifyCharUuid = 'cf110003-9150-4e58-8e2e-ce11fa110001';
const int kDefaultWifiP2pPort = 19150;
const String kDefaultRelayHost = '192.168.4.1';
/// Maximum UTF-8 plaintext bytes per KCI-signed single LoRa frame (`48B hdr + 116B signed AEAD + 4B PoW + 52B = 220B`).
const int kMaxSignedLoraPlaintextBytes = 52;
/// Domain separator of the gateway WebSocket registration signature; must equal the `welcome` frame's
/// `regDomain` and `mesh_core::crypto::WS_REGISTRATION_DOMAIN` (`H-8`).
const String kWsRegistrationDomain = 'cellfall.ws.reg.v1';

class NodeIdentityInfo {
  final String brandName;
  final String brandUpper;
  final String destinationId;
  final String ed25519PubHex;
  final String x25519PubHex;
  final String seedHex;
  final String transferPhrase;
  final int announceSeq;
  final String bleServiceUuid;
  final String bleWriteCharUuid;
  final String bleNotifyCharUuid;
  final int wifiP2pPort;
  final String relayCaptiveHost;
  final bool nativeRustBacked;

  String get quickPhrase => transferPhrase;

  const NodeIdentityInfo({
    this.brandName = kBrandName,
    this.brandUpper = kBrandUpper,
    required this.destinationId,
    required this.ed25519PubHex,
    required this.x25519PubHex,
    required this.seedHex,
    required this.transferPhrase,
    this.announceSeq = 1,
    this.bleServiceUuid = kDefaultBleServiceUuid,
    this.bleWriteCharUuid = kDefaultBleWriteCharUuid,
    this.bleNotifyCharUuid = kDefaultBleNotifyCharUuid,
    this.wifiP2pPort = kDefaultWifiP2pPort,
    this.relayCaptiveHost = kDefaultRelayHost,
    required this.nativeRustBacked,
  });
}

/// Fail-closed Dart FFI bridge to `libmesh_ffi` (`mesh-core` `#![no_std]` Rust engine).
class CellFallMeshBridge {
  ffi.DynamicLibrary? _lib;
  ffi.Pointer<ffi.Void>? _handle;

  ffi.DynamicLibrary get rawLibraryForTest => _lib!;

  _NodeFreeDart? _nodeFree;
  _NodeInfoNative? _nodeInfo;
  _StrFreeDart? _strFree;
  _SealDmDart? _sealSignedDm;
  _OpenSignedDmNative? _openSignedDm;
  _BuildAnnounceDart? _buildAnnounce;
  _BuildSosDart? _buildSos;
  _BuildCustodySyncNative? _buildCustodySync;
  _InspectSignedFrameNative? _inspectSignedFrame;
  _VerifyPeerBindingDart? _verifyPeerBinding;
  _SignSmsRelayNative? _signSmsRelay;
  _SignWsRegistrationNative? _signWsRegistration;
  _VerifyBulletinNative? _verifyBulletin;
  _VerifyDeliveryAckNative? _verifyDeliveryAck;

  late final NodeIdentityInfo localNode;

  CellFallMeshBridge({
    String? explicitLibraryPath,
    String? seedHex,
    String? transferPhrase,
    int announceSeqFloor = 1,
    bool restoreFromPhraseOnly = false,
    bool allowCandidateFallback = true,
  }) {
    final envPath = Platform.environment['CELLFALL_FFI_LIB']?.trim();
    final candidates = <String>[
      if (explicitLibraryPath != null) explicitLibraryPath,
      if ((explicitLibraryPath == null || allowCandidateFallback) &&
          envPath != null &&
          envPath.isNotEmpty)
        envPath,
      if (explicitLibraryPath == null || allowCandidateFallback) ...<String>[
        '../target/release/libmesh_ffi.so',
        '../target/debug/libmesh_ffi.so',
        'target/release/libmesh_ffi.so',
        'target/debug/libmesh_ffi.so',
        'libmesh_ffi.so',
      ],
    ];

    for (final path in candidates) {
      if (File(path).existsSync()) {
        _lib = ffi.DynamicLibrary.open(path);
        break;
      }
    }

    if (_lib == null &&
        Platform.isAndroid &&
        (explicitLibraryPath == null || allowCandidateFallback)) {
      try {
        _lib = ffi.DynamicLibrary.open('libmesh_ffi.so');
      } catch (_) {}
    }

    if (_lib == null) {
      throw StateError(
        'Native libmesh_ffi.so unavailable — set CELLFALL_FFI_LIB or build mesh-ffi; refusing insecure fallback.',
      );
    }

    final nodeNew = _lib!
        .lookupFunction<_NodeNewNative, _NodeNewNative>('cellfall_node_new_random');
    final nodeFromPhrase = _lib!.lookupFunction<_NodeFromPhraseNative,
        _NodeFromPhraseNative>('cellfall_node_from_phrase_utf8');
    final nodeFromSeedAndPhrase = _lib!.lookupFunction<
        _NodeFromSeedAndPhraseNative,
        _NodeFromSeedAndPhraseDart>('cellfall_node_from_seed_and_phrase');
    _nodeFree =
        _lib!.lookupFunction<_NodeFreeNative, _NodeFreeDart>('cellfall_node_free');
    _nodeInfo = _lib!
        .lookupFunction<_NodeInfoNative, _NodeInfoNative>('cellfall_node_info_json');
    _strFree =
        _lib!.lookupFunction<_StrFreeNative, _StrFreeDart>('cellfall_string_free');
    // H-10 & N-11: legacy unsigned DM seal/open/inspect exports no longer ship in `libmesh_ffi`.
    _sealSignedDm = _lib!.lookupFunction<_SealDmNative, _SealDmDart>(
        'cellfall_seal_signed_dm_hex');
    _openSignedDm = _lib!.lookupFunction<_OpenSignedDmNative,
        _OpenSignedDmNative>('cellfall_open_signed_dm_utf8');
    _buildAnnounce = _lib!.lookupFunction<_BuildAnnounceNative, _BuildAnnounceDart>(
        'cellfall_build_announce_hex');
    _buildSos =
        _lib!.lookupFunction<_BuildSosNative, _BuildSosDart>('cellfall_build_sos_hex');
    _buildCustodySync = _lib!.lookupFunction<_BuildCustodySyncNative,
        _BuildCustodySyncNative>('cellfall_build_custody_sync_hex');
    _inspectSignedFrame = _lib!.lookupFunction<_InspectSignedFrameNative,
        _InspectSignedFrameNative>('cellfall_inspect_signed_frame_json');
    _verifyPeerBinding = _lib!.lookupFunction<_VerifyPeerBindingNative,
        _VerifyPeerBindingDart>('cellfall_verify_peer_binding');
    _signSmsRelay = _lib!.lookupFunction<_SignSmsRelayNative, _SignSmsRelayNative>(
        'cellfall_sign_sms_relay_json');
    _signWsRegistration = _lib!.lookupFunction<_SignWsRegistrationNative,
        _SignWsRegistrationNative>('cellfall_sign_ws_registration_hex');
    _verifyBulletin = _lib!.lookupFunction<_VerifyBulletinNative,
        _VerifyBulletinNative>('cellfall_verify_bulletin_json');
    _verifyDeliveryAck = _lib!.lookupFunction<_VerifyDeliveryAckNative,
        _VerifyDeliveryAckNative>('cellfall_verify_delivery_ack_json');

    if (restoreFromPhraseOnly &&
        transferPhrase != null &&
        transferPhrase.trim().isNotEmpty) {
      final pPtr = transferPhrase.trim().toNativeUtf8();
      final restored = nodeFromPhrase(pPtr);
      if (restored.address == 0) {
        calloc.free(pPtr);
        throw ArgumentError(
          'Invalid 24-word recovery phrase or 12-word transfer phrase passed to CellFallMeshBridge',
        );
      }
      if (announceSeqFloor > 1) {
        _handle = restored;
        final tmpInfo = _readNodeInfo();
        _nodeFree!(restored);
        final seedPtr = tmpInfo.seedHex.toNativeUtf8();
        final elevated =
            nodeFromSeedAndPhrase(seedPtr, pPtr, announceSeqFloor);
        calloc.free(seedPtr);
        calloc.free(pPtr);
        if (elevated.address == 0) {
          throw StateError('Failed to apply announceSeqFloor on restored phrase');
        }
        _handle = elevated;
      } else {
        calloc.free(pPtr);
        _handle = restored;
      }
    } else if (seedHex != null && seedHex.trim().isNotEmpty) {
      final seedPtr = seedHex.trim().toNativeUtf8();
      final phrasePtr = (transferPhrase != null && transferPhrase.trim().isNotEmpty)
          ? transferPhrase.trim().toNativeUtf8()
          : ffi.nullptr.cast<Utf8>();
      final restored = nodeFromSeedAndPhrase(
        seedPtr,
        phrasePtr,
        announceSeqFloor < 1 ? 1 : announceSeqFloor,
      );
      calloc.free(seedPtr);
      if (phrasePtr.address != 0) {
        calloc.free(phrasePtr);
      }
      if (restored.address == 0) {
        throw ArgumentError('Invalid 32-byte hex seed passed to CellFallMeshBridge');
      }
      _handle = restored;
    } else {
      _handle = nodeNew();
    }

    if (_handle == null || _handle!.address == 0) {
      throw StateError('Failed to allocate native FfiNodeHandle');
    }

    localNode = _readNodeInfo();
  }

  NodeIdentityInfo _readNodeInfo() {
    final infoPtr = _nodeInfo!(_handle!);
    final map = jsonDecode(infoPtr.toDartString()) as Map<String, dynamic>;
    _strFree!(infoPtr);

    return NodeIdentityInfo(
      brandName: (map['brandName'] as String?) ?? kBrandName,
      brandUpper: (map['brandUpper'] as String?) ?? kBrandUpper,
      destinationId: map['destinationId'] as String,
      ed25519PubHex: map['ed25519PubHex'] as String,
      x25519PubHex: map['x25519PubHex'] as String,
      seedHex: map['seedHex'] as String,
      transferPhrase: (map['transferPhrase'] as String?) ??
          (map['recoveryPhrase24'] as String?) ??
          (map['quickPhrase'] as String? ?? ''),
      announceSeq: (map['announceSeq'] as num?)?.toInt() ?? 1,
      bleServiceUuid:
          (map['bleServiceUuid'] as String?) ?? kDefaultBleServiceUuid,
      bleWriteCharUuid:
          (map['bleWriteCharUuid'] as String?) ?? kDefaultBleWriteCharUuid,
      bleNotifyCharUuid:
          (map['bleNotifyCharUuid'] as String?) ?? kDefaultBleNotifyCharUuid,
      wifiP2pPort: (map['wifiP2pPort'] as num?)?.toInt() ?? kDefaultWifiP2pPort,
      relayCaptiveHost:
          (map['relayCaptiveHost'] as String?) ?? kDefaultRelayHost,
      nativeRustBacked: true,
    );
  }

  int currentAnnounceSeq() {
    _ensureActive();
    final infoPtr = _nodeInfo!(_handle!);
    final map = jsonDecode(infoPtr.toDartString()) as Map<String, dynamic>;
    _strFree!(infoPtr);
    return (map['announceSeq'] as num?)?.toInt() ?? localNode.announceSeq;
  }

  void _ensureActive() {
    if (_handle == null || _handle!.address == 0) {
      throw StateError('CellFallMeshBridge has been disposed');
    }
  }

  /// Extracts the big-endian `packet_id` (`u32` at Wire v2 header bytes 4..8, hex chars 8..16) from `wireHex`.
  static int? extractPacketIdFromWireHex(String wireHex) {
    if (wireHex.length < 16) return null;
    final b0 = int.tryParse(wireHex.substring(8, 10), radix: 16);
    final b1 = int.tryParse(wireHex.substring(10, 12), radix: 16);
    final b2 = int.tryParse(wireHex.substring(12, 14), radix: 16);
    final b3 = int.tryParse(wireHex.substring(14, 16), radix: 16);
    if (b0 == null || b1 == null || b2 == null || b3 == null) return null;
    return (((b0 << 24) | (b1 << 16) | (b2 << 8) | b3).toUnsigned(32));
  }

  /// Splits UTF-8 text cleanly on codepoint boundaries so every KCI-signed DM frame stays `<= 220 B` (`H-10`, `H-1`).
  static List<String> splitUtf8ByByteCap(
    String text, {
    int maxBytes = kMaxSignedLoraPlaintextBytes,
  }) {
    if (utf8.encode(text).length <= maxBytes) {
      return <String>[text];
    }
    final chunks = <String>[];
    final current = StringBuffer();
    int currentBytes = 0;
    for (final rune in text.runes) {
      final ch = String.fromCharCode(rune);
      final chLen = utf8.encode(ch).length;
      if (currentBytes + chLen > maxBytes && currentBytes > 0) {
        chunks.add(current.toString());
        current.clear();
        currentBytes = 0;
      }
      current.write(ch);
      currentBytes += chLen;
    }
    if (currentBytes > 0) {
      chunks.add(current.toString());
    }
    return chunks;
  }

  /// Verifies `Truncated128(BLAKE3("cellfall.dest.v1" || ed25519 || x25519)) == destHex` (`C-4`, `P2-10`, `P2-28`).
  bool verifyPeerBinding({
    required String destHex,
    required String ed25519Hex,
    required String x25519Hex,
  }) {
    _ensureActive();
    final dstPtr = destHex.trim().toNativeUtf8();
    final edPtr = ed25519Hex.trim().toNativeUtf8();
    final xPtr = x25519Hex.trim().toNativeUtf8();
    final ok = _verifyPeerBinding!(dstPtr, edPtr, xPtr);
    calloc.free(dstPtr);
    calloc.free(edPtr);
    calloc.free(xPtr);
    return ok == 1;
  }

  String sealSignedDirectMessage({
    required String recipientDestHex,
    required String recipientX25519Hex,
    required String plaintext,
    int qosLevel = 1,
  }) {
    _ensureActive();
    final dstPtr = recipientDestHex.toNativeUtf8();
    final rxPtr = recipientX25519Hex.toNativeUtf8();
    final ptPtr = plaintext.toNativeUtf8();
    final outPtr = _sealSignedDm!(_handle!, dstPtr, rxPtr, ptPtr, qosLevel);
    final hex = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(dstPtr);
    calloc.free(rxPtr);
    calloc.free(ptPtr);
    if (hex.isEmpty) {
      throw ArgumentError('Native mesh-ffi rejected sealSignedDirectMessage parameters');
    }
    return hex;
  }

  /// Strictly opens and verifies a KCI-resistant inner-Ed25519-signed DM (`H-10`, `P2-42`).
  /// Rejects unsigned or forged-sender frames.
  String openDirectMessage({
    required String senderX25519Hex,
    required String senderEd25519Hex,
    required String wireFrameHex,
  }) {
    _ensureActive();
    if (senderEd25519Hex.trim().isEmpty) {
      throw StateError('H-10: senderEd25519Hex is required for KCI-signed DM verification');
    }
    final sedPtr = senderEd25519Hex.toNativeUtf8();
    final sxPtr = senderX25519Hex.toNativeUtf8();
    final wfPtr = wireFrameHex.toNativeUtf8();
    final outPtr = _openSignedDm!(_handle!, sedPtr, sxPtr, wfPtr);
    final pt = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(sedPtr);
    calloc.free(sxPtr);
    calloc.free(wfPtr);
    if (pt.isEmpty) {
      throw StateError('KCI-signed AEAD verification, DestinationId binding, or Ed25519 inner signature failed');
    }
    return pt;
  }

  /// Builds an Ed25519-signed + SEAD hop-chained `FrameType::Announce` wire frame (`Wire v2` + 16-bit PoW).
  String buildAnnounceHex({
    required String alias,
    int capabilities = 0x12,
  }) {
    _ensureActive();
    final aliasPtr = alias.toNativeUtf8();
    final outPtr = _buildAnnounce!(_handle!, aliasPtr, capabilities);
    final hex = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(aliasPtr);
    return hex;
  }

  /// Sentinel coordinate (`i32::MIN` = `-2,147,483,648`) used when no valid GPS fix is available (`N-10`, `B-CLI-4`).
  static const int kUnknownCoordE6 = -2147483648;

  /// Builds a signed, neighborhood-coarsened `QoSClass::P0Sos` `FrameType::SosBroadcast` wire frame (`P2-34`, `§4 #5`).
  String buildSosHex({
    required int triageCode,
    int latE6 = kUnknownCoordE6,
    int lonE6 = kUnknownCoordE6,
    int batteryPct = 100,
    required String note,
  }) {
    _ensureActive();
    final notePtr = note.toNativeUtf8();
    final outPtr = _buildSos!(
      _handle!,
      triageCode,
      latE6,
      lonE6,
      batteryPct,
      notePtr,
    );
    final hex = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(notePtr);
    return hex;
  }

  /// Builds a `packet_id`-bound Ed25519-signed `CustodySyncRequest` pull frame (`P2-16`, `§4 #12`).
  String buildCustodySyncHex() {
    _ensureActive();
    final outPtr = _buildCustodySync!(_handle!);
    final hex = outPtr.toDartString();
    _strFree!(outPtr);
    return hex;
  }

  /// Builds an Ed25519-signed `tx_sms_relay` WebSocket payload (`cellfall.sms.v3`) whose SMS-relay Micro-PoW
  /// the native layer mines at `mesh_core::crypto::DEFAULT_SMS_POW_BITS` (18 bits, `H-3`, `P2-19`, `P2-L9`).
  String buildSignedSmsRelayJson({
    required String toPhone,
    required String body,
  }) {
    _ensureActive();
    final phonePtr = toPhone.toNativeUtf8();
    final bodyPtr = body.toNativeUtf8();
    final outPtr = _signSmsRelay!(_handle!, phonePtr, bodyPtr);
    final jsonStr = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(phonePtr);
    calloc.free(bodyPtr);
    return jsonStr;
  }

  static final RegExp _wsRegistrationSigPattern = RegExp(r'^[0-9a-f]{128}$');

  /// Signs the gateway WebSocket registration challenge `"cellfall.ws.reg.v1" || nonce_16b || dest_16b`
  /// with this node's Ed25519 identity key (`H-8`). `authNonceHex` is the 32-hex-char nonce from the
  /// current connection's `welcome` frame. Returns the 128-lowercase-hex `authSigHex`, or `null` when the
  /// native layer refuses the nonce (not hex, or not exactly 16 bytes); on `null` no registration may be sent.
  String? signWsRegistrationHex({required String authNonceHex}) {
    _ensureActive();
    final noncePtr = authNonceHex.trim().toNativeUtf8();
    final outPtr = _signWsRegistration!(_handle!, noncePtr);
    final sigHex = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(noncePtr);
    return _wsRegistrationSigPattern.hasMatch(sigHex) ? sigHex : null;
  }

  /// Verifies a `SignedBulletin v2` against a pinned gateway Ed25519 public key and returns ONLY
  /// the authenticated UTF-8 bulletin text (`null` if signature/expiry invalid, `P2-22`).
  String? verifyBulletin({
    required String gatewayEd25519Hex,
    required String signedPayloadHex,
  }) {
    _ensureActive();
    final gwPtr = gatewayEd25519Hex.toNativeUtf8();
    final payPtr = signedPayloadHex.toNativeUtf8();
    final outPtr = _verifyBulletin!(gwPtr, payPtr);
    final rawJson = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(gwPtr);
    calloc.free(payPtr);
    final map = jsonDecode(rawJson) as Map<String, dynamic>;
    if (map['valid'] == true) {
      return map['verifiedText'] as String?;
    }
    return null;
  }

  /// Cryptographically verifies a 152-byte timestamped `DeliveryAckReceipt` (`L-07`) against a stored outbound `WireFrame`.
  int? verifyDeliveryAck({
    required String receiptHex,
    required String expectedRecipientDestHex,
    required String storedWireHex,
  }) {
    _ensureActive();
    final recPtr = receiptHex.toNativeUtf8();
    final dstPtr = expectedRecipientDestHex.toNativeUtf8();
    final wfPtr = storedWireHex.toNativeUtf8();
    final outPtr = _verifyDeliveryAck!(recPtr, dstPtr, wfPtr);
    final rawJson = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(recPtr);
    calloc.free(dstPtr);
    calloc.free(wfPtr);
    final map = jsonDecode(rawJson) as Map<String, dynamic>;
    if (map['valid'] == true) {
      return (map['ackedPacketId'] as num?)?.toInt();
    }
    return null;
  }

  /// KCI-hardened frame inspector enforcing cryptographic verification BEFORE dedup/self-echo (`H-7`)
  /// and `DestinationId` binding + inner Ed25519 signature on inbound DMs (`C-4`, `H-10`, `P2-42`).
  Map<String, dynamic> inspectSignedFrame({
    required String wireFrameHex,
    String knownSenderEd25519Hex = '',
    String knownSenderX25519Hex = '',
  }) {
    _ensureActive();
    final wfPtr = wireFrameHex.toNativeUtf8();
    final sedPtr = knownSenderEd25519Hex.toNativeUtf8();
    final sxPtr = knownSenderX25519Hex.toNativeUtf8();
    final outPtr = _inspectSignedFrame!(_handle!, wfPtr, sedPtr, sxPtr);
    final rawJson = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(wfPtr);
    calloc.free(sedPtr);
    calloc.free(sxPtr);
    return jsonDecode(rawJson) as Map<String, dynamic>;
  }

  void dispose() {
    if (_handle != null && _handle!.address != 0 && _nodeFree != null) {
      _nodeFree!(_handle!);
      _handle = null;
    }
  }
}
