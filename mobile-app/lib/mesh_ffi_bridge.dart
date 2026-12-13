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

const String kBrandName = 'CellFall™';
const String kBrandUpper = 'CELLFALL™';

class NodeIdentityInfo {
  final String brandName;
  final String brandUpper;
  final String destinationId;
  final String ed25519PubHex;
  final String x25519PubHex;
  final String quickPhrase;
  final bool nativeRustBacked;

  const NodeIdentityInfo({
    this.brandName = kBrandName,
    this.brandUpper = kBrandUpper,
    required this.destinationId,
    required this.ed25519PubHex,
    required this.x25519PubHex,
    required this.quickPhrase,
    required this.nativeRustBacked,
  });
}

/// Bridges Flutter UI to `libmesh_ffi` (`mesh-core` Rust `no_std` engine) via `dart:ffi`,
/// with an automatic pure-Dart fallback when running in UI widget previews without a `.so` path.
class CellFallMeshBridge {
  ffi.DynamicLibrary? _lib;
  ffi.Pointer<ffi.Void>? _handle;

  _NodeFreeDart? _nodeFree;
  _NodeInfoNative? _nodeInfo;
  _StrFreeDart? _strFree;
  _SealDmDart? _sealDm;
  _OpenDmNative? _openDm;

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
      final nodeNew =
          _lib!.lookupFunction<_NodeNewNative, _NodeNewNative>('cellfall_node_new_random');
      _nodeFree =
          _lib!.lookupFunction<_NodeFreeNative, _NodeFreeDart>('cellfall_node_free');
      _nodeInfo =
          _lib!.lookupFunction<_NodeInfoNative, _NodeInfoNative>('cellfall_node_info_json');
      _strFree =
          _lib!.lookupFunction<_StrFreeNative, _StrFreeDart>('cellfall_string_free');
      _sealDm =
          _lib!.lookupFunction<_SealDmNative, _SealDmDart>('cellfall_seal_dm_hex');
      _openDm =
          _lib!.lookupFunction<_OpenDmNative, _OpenDmNative>('cellfall_open_dm_utf8');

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

  void dispose() {
    if (_handle != null && _nodeFree != null) {
      _nodeFree!(_handle!);
      _handle = null;
    }
  }
}
