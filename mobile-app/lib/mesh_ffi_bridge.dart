import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _NodeNewNative = ffi.Pointer<ffi.Void> Function();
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
  final String quickPhrase;
  final String bleServiceUuid;
  final String bleWriteCharUuid;
  final String bleNotifyCharUuid;
  final int wifiP2pPort;
  final String relayCaptiveHost;
  final bool nativeRustBacked;

  const NodeIdentityInfo({
    this.brandName = kBrandName,
    this.brandUpper = kBrandUpper,
    required this.destinationId,
    required this.ed25519PubHex,
    required this.x25519PubHex,
    required this.quickPhrase,
    this.bleServiceUuid = kDefaultBleServiceUuid,
    this.bleWriteCharUuid = kDefaultBleWriteCharUuid,
    this.bleNotifyCharUuid = kDefaultBleNotifyCharUuid,
    this.wifiP2pPort = kDefaultWifiP2pPort,
    this.relayCaptiveHost = kDefaultRelayHost,
    required this.nativeRustBacked,
  });
}

/// Bridges Flutter UI and live BLE / Wi-Fi Direct / Relay transports to `libmesh_ffi`
/// (`mesh-core` `#![no_std]` Rust engine) via `dart:ffi`.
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

  late final NodeIdentityInfo localNode;

  CellFallMeshBridge({String? explicitLibraryPath}) {
    final candidates = <String>[
      if (explicitLibraryPath != null) explicitLibraryPath,
      '../target/release/libmesh_ffi.so',
      '../target/debug/libmesh_ffi.so',
      'libmesh_ffi.so',
    ];

    for (final path in candidates) {
      if (File(path).existsSync()) {
        _lib = ffi.DynamicLibrary.open(path);
        break;
      }
    }

    if (_lib == null && Platform.isAndroid) {
      try {
        _lib = ffi.DynamicLibrary.open('libmesh_ffi.so');
      } catch (_) {}
    }

    if (_lib != null) {
      final nodeNew = _lib!
          .lookupFunction<_NodeNewNative, _NodeNewNative>('cellfall_node_new_random');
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
      _buildSos = _lib!
          .lookupFunction<_BuildSosNative, _BuildSosDart>('cellfall_build_sos_hex');
      _inspectFrame = _lib!.lookupFunction<_InspectFrameNative, _InspectFrameNative>(
          'cellfall_inspect_frame_json');

      _handle = nodeNew();
      final infoPtr = _nodeInfo!(_handle!);
      final map = jsonDecode(infoPtr.toDartString()) as Map<String, dynamic>;
      _strFree!(infoPtr);

      localNode = NodeIdentityInfo(
        brandName: (map['brandName'] as String?) ?? kBrandName,
        brandUpper: (map['brandUpper'] as String?) ?? kBrandUpper,
        destinationId: map['destinationId'] as String,
        ed25519PubHex: map['ed25519PubHex'] as String,
        x25519PubHex: map['x25519PubHex'] as String,
        quickPhrase: map['quickPhrase'] as String,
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
    } else {
      localNode = const NodeIdentityInfo(
        destinationId: '7f3a91c04e22b8195d0a11ee42bc9901',
        ed25519PubHex:
            '1111111111111111111111111111111111111111111111111111111111111111',
        x25519PubHex:
            '2222222222222222222222222222222222222222222222222222222222222222',
        quickPhrase: 'alder-beacon-cedar-ember-glacier-quartz',
        nativeRustBacked: false,
      );
    }
  }

  String sealDirectMessage({
    required String recipientDestHex,
    required String recipientX25519Hex,
    required String plaintext,
    int qosLevel = 1,
  }) {
    if (_handle == null || _sealDm == null) {
      return '2c000100${utf8.encode(plaintext).map((b) => b.toRadixString(16).padLeft(2, '0')).join()}';
    }
    final dstPtr = recipientDestHex.toNativeUtf8();
    final rxPtr = recipientX25519Hex.toNativeUtf8();
    final ptPtr = plaintext.toNativeUtf8();
    final outPtr = _sealDm!(_handle!, dstPtr, rxPtr, ptPtr, qosLevel);
    final hex = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(dstPtr);
    calloc.free(rxPtr);
    calloc.free(ptPtr);
    return hex;
  }

  String openDirectMessage({
    required String senderX25519Hex,
    required String wireFrameHex,
  }) {
    if (_handle == null || _openDm == null) {
      return '';
    }
    final sxPtr = senderX25519Hex.toNativeUtf8();
    final wfPtr = wireFrameHex.toNativeUtf8();
    final outPtr = _openDm!(_handle!, sxPtr, wfPtr);
    final pt = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(sxPtr);
    calloc.free(wfPtr);
    return pt;
  }

  /// Builds an Ed25519-signed `FrameType::Announce` wire frame for BLE / Wi-Fi Direct discovery.
  String buildAnnounceHex({
    required String alias,
    int capabilities = 0x12, // CAP_DTN_MAILBOX | CAP_HIGH_BW
  }) {
    if (_handle == null || _buildAnnounce == null) {
      return '';
    }
    final aliasPtr = alias.toNativeUtf8();
    final outPtr = _buildAnnounce!(_handle!, aliasPtr, capabilities);
    final hex = outPtr.toDartString();
    _strFree!(outPtr);
    calloc.free(aliasPtr);
    return hex;
  }

  /// Builds a `QoSClass::P0Sos` `FrameType::SosBroadcast` wire frame (`TriageCheckIn`).
  String buildSosHex({
    required int triageCode,
    int latE6 = 45523064,
    int lonE6 = -122676483,
    int batteryPct = 92,
    required String note,
  }) {
    if (_handle == null || _buildSos == null) {
      return '';
    }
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

  /// Decodes, deduplicates, verifies, and (if addressed to this node) decrypts an inbound `WireFrame`.
  Map<String, dynamic> inspectFrame({
    required String wireFrameHex,
    String knownSenderX25519Hex = '',
  }) {
    if (_handle == null || _inspectFrame == null) {
      return const <String, dynamic>{'valid': false, 'error': 'ffi_unavailable'};
    }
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
    if (_handle != null && _nodeFree != null) {
      _nodeFree!(_handle!);
      _handle = null;
    }
  }
}
