import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _NodeNewNative = ffi.Pointer<ffi.Void> Function();
typedef _NodeFromSeedNative = ffi.Pointer<ffi.Void> Function(ffi.Pointer<Utf8>);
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

typedef _OpenDmNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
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

typedef _InspectFrameNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
);

typedef _SignSmsRelayNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<ffi.Void>,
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

class NodeIdentityInfo {
  final String brandName;
  final String brandUpper;
  final String destinationId;
  final String ed25519PubHex;
  final String x25519PubHex;
  final String seedHex;
  final String transferPhrase;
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
    this.bleServiceUuid = kDefaultBleServiceUuid,
    this.bleWriteCharUuid = kDefaultBleWriteCharUuid,
    this.bleNotifyCharUuid = kDefaultBleNotifyCharUuid,
    this.wifiP2pPort = kDefaultWifiP2pPort,
    this.relayCaptiveHost = kDefaultRelayHost,
    required this.nativeRustBacked,
  });
}

/// Fail-closed Dart FFI bridge to `libmesh_ffi` (`mesh-core` `#![no_std]` Rust engine).
///
/// Refuses to synthesize a shared static identity or transmit unencrypted `'2c000100...'`
/// frames if the native library cannot be loaded (`F-01`), and supports restoring a persisted
/// 32-byte CSPRNG identity seed across restarts (`F-08`).
class CellFallMeshBridge {
  ffi.DynamicLibrary? _lib;
  ffi.Pointer<ffi.Void>? _handle;

  _NodeFreeDart? _nodeFree;
  _NodeInfoNative? _nodeInfo;
  _StrFreeDart? _strFree;
  _SealDmDart? _sealDm;
  _OpenDmNative? _openDm;
  _BuildAnnounceDart? _buildAnnounce;
  _BuildSosDart? _buildSos;
  _InspectFrameNative? _inspectFrame;
  _SignSmsRelayNative? _signSmsRelay;

  late final NodeIdentityInfo localNode;

  CellFallMeshBridge({
    String? explicitLibraryPath,
    String? seedHex,
    bool allowCandidateFallback = true,
  }) {
    final candidates = <String>[
      if (explicitLibraryPath != null) explicitLibraryPath,
      if (explicitLibraryPath == null || allowCandidateFallback) ...<String>[
        '../target/release/libmesh_ffi.so',
        '../target/debug/libmesh_ffi.so',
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
        'Native libmesh_ffi.so unavailable — refusing insecure plaintext or static-key fallback.',
      );
    }

    final nodeNew = _lib!
        .lookupFunction<_NodeNewNative, _NodeNewNative>('cellfall_node_new_random');
    final nodeFromSeed = _lib!.lookupFunction<_NodeFromSeedNative,
        _NodeFromSeedNative>('cellfall_node_from_seed_hex');
    _nodeFree =
        _lib!.lookupFunction<_NodeFreeNative, _NodeFreeDart>('cellfall_node_free');
    _nodeInfo = _lib!
        .lookupFunction<_NodeInfoNative, _NodeInfoNative>('cellfall_node_info_json');
    _strFree =
        _lib!.lookupFunction<_StrFreeNative, _StrFreeDart>('cellfall_string_free');
    _sealDm =
        _lib!.lookupFunction<_SealDmNative, _SealDmDart>('cellfall_seal_dm_hex');
    _openDm =
        _lib!.lookupFunction<_OpenDmNative, _OpenDmNative>('cellfall_open_dm_utf8');
    _buildAnnounce = _lib!.lookupFunction<_BuildAnnounceNative, _BuildAnnounceDart>(
        'cellfall_build_announce_hex');
    _buildSos =
        _lib!.lookupFunction<_BuildSosNative, _BuildSosDart>('cellfall_build_sos_hex');
    _inspectFrame = _lib!.lookupFunction<_InspectFrameNative, _InspectFrameNative>(
        'cellfall_inspect_frame_json');
    _signSmsRelay = _lib!.lookupFunction<_SignSmsRelayNative, _SignSmsRelayNative>(
        'cellfall_sign_sms_relay_json');

    if (seedHex != null && seedHex.trim().isNotEmpty) {
      final seedPtr = seedHex.trim().toNativeUtf8();
      final restored = nodeFromSeed(seedPtr);
      calloc.free(seedPtr);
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

    final infoPtr = _nodeInfo!(_handle!);
    final map = jsonDecode(infoPtr.toDartString()) as Map<String, dynamic>;
    _strFree!(infoPtr);

    localNode = NodeIdentityInfo(
      brandName: (map['brandName'] as String?) ?? kBrandName,
      brandUpper: (map['brandUpper'] as String?) ?? kBrandUpper,
      destinationId: map['destinationId'] as String,
      ed25519PubHex: map['ed25519PubHex'] as String,
      x25519PubHex: map['x25519PubHex'] as String,
      seedHex: map['seedHex'] as String,
      transferPhrase:
          (map['transferPhrase'] as String?) ?? (map['quickPhrase'] as String),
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

  void _ensureActive() {
    if (_handle == null || _handle!.address == 0) {
      throw StateError('CellFallMeshBridge has been disposed');
    }
  }

  String sealDirectMessage({
    required String recipientDestHex,
    required String recipientX25519Hex,
    required String plaintext,
    int qosLevel = 1,
  }) {
    _ensureActive();
    final dstPtr = recipientDestHex.toNativeUtf8();
    final rxPtr = recipientX25519Hex.toNativeUtf8();
    final ptPtr = plaintext.toNativeUtf8();
    final outPtr = _sealDm!(_handle!, dstPtr, rxPtr, ptPtr, qosLevel);
    final hex = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(dstPtr);
    calloc.free(rxPtr);
    calloc.free(ptPtr);
    if (hex.isEmpty) {
      throw ArgumentError('Native mesh-ffi rejected sealDirectMessage parameters');
    }
    return hex;
  }

  String openDirectMessage({
    required String senderX25519Hex,
    required String wireFrameHex,
  }) {
    _ensureActive();
    final sxPtr = senderX25519Hex.toNativeUtf8();
    final wfPtr = wireFrameHex.toNativeUtf8();
    final outPtr = _openDm!(_handle!, sxPtr, wfPtr);
    final pt = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(sxPtr);
    calloc.free(wfPtr);
    return pt;
  }

  /// Builds an Ed25519-signed `FrameType::Announce` wire frame (`Wire v2` + Micro-PoW).
  String buildAnnounceHex({
    required String alias,
    int capabilities = 0x12, // CAP_DTN_MAILBOX | CAP_HIGH_BW
  }) {
    _ensureActive();
    final aliasPtr = alias.toNativeUtf8();
    final outPtr = _buildAnnounce!(_handle!, aliasPtr, capabilities);
    final hex = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(aliasPtr);
    return hex;
  }

  /// Builds a `QoSClass::P0Sos` `FrameType::SosBroadcast` wire frame (`TriageCheckIn`).
  /// Defaults to `(0, 0)` when no live GPS fix is available instead of fabricating coordinates (`F-02`).
  String buildSosHex({
    required int triageCode,
    int latE6 = 0,
    int lonE6 = 0,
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

  /// Builds an Ed25519-signed `tx_sms_relay` WebSocket payload (`cellfall.sms.v2`, `C-01`).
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

  /// Decodes, verifies PoW/signature, deduplicates post-validation, and (if addressed to this node) decrypts an inbound `WireFrame`.
  Map<String, dynamic> inspectFrame({
    required String wireFrameHex,
    String knownSenderX25519Hex = '',
  }) {
    _ensureActive();
    final wfPtr = wireFrameHex.toNativeUtf8();
    final sxPtr = knownSenderX25519Hex.toNativeUtf8();
    final outPtr = _inspectFrame!(_handle!, wfPtr, sxPtr);
    final rawJson = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(wfPtr);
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
