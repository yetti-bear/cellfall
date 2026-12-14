import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'mesh_ffi_bridge.dart';

/// Thrown when an existing persisted node-state file is corrupt/unreadable so the app fails closed
/// (`P2-25`) rather than silently overwriting the citizen's cryptographic identity.
class CorruptNodeStateException implements Exception {
  final String message;
  const CorruptNodeStateException(this.message);
  @override
  String toString() => 'CorruptNodeStateException: $message';
}

class MeshContact {
  final String alias;
  final String destHex;
  final String x25519Hex;
  final String publicSubtitle;
  final String seniorSubtitle;
  final bool verified;
  final bool isOutOfTownSms;
  final String? smsPhone;

  const MeshContact({
    required this.alias,
    required this.destHex,
    required this.x25519Hex,
    required this.publicSubtitle,
    required this.seniorSubtitle,
    required this.verified,
    this.isOutOfTownSms = false,
    this.smsPhone,
  });

  MeshContact copyWith({
    String? alias,
    String? publicSubtitle,
    String? seniorSubtitle,
    bool? verified,
  }) {
    return MeshContact(
      alias: alias ?? this.alias,
      destHex: destHex,
      x25519Hex: x25519Hex,
      publicSubtitle: publicSubtitle ?? this.publicSubtitle,
      seniorSubtitle: seniorSubtitle ?? this.seniorSubtitle,
      verified: verified ?? this.verified,
      isOutOfTownSms: isOutOfTownSms,
      smsPhone: smsPhone,
    );
  }
}

class PendingDtnOutboxItem {
  final int packetId;
  final String recipientDestHex;
  final bool isBroadcast;
  final String wireHex;
  final int createdAtS;
  int lastAttemptS;
  int attempts;

  PendingDtnOutboxItem({
    required this.packetId,
    required this.recipientDestHex,
    required this.isBroadcast,
    required this.wireHex,
    required this.createdAtS,
    required this.lastAttemptS,
    this.attempts = 0,
  });

  Map<String, dynamic> toJson() => <String, dynamic>{
        'packetId': packetId,
        'recipientDestHex': recipientDestHex,
        'isBroadcast': isBroadcast,
        'wireHex': wireHex,
        'createdAtS': createdAtS,
        'lastAttemptS': lastAttemptS,
        'attempts': attempts,
      };

  static PendingDtnOutboxItem? fromJson(dynamic raw) {
    if (raw is String && raw.isNotEmpty) {
      final pid = CellFallMeshBridge.extractPacketIdFromWireHex(raw) ?? 0;
      final dst = raw.length >= 64 ? raw.substring(32, 64).toLowerCase() : '';
      final nowS = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      return PendingDtnOutboxItem(
        packetId: pid,
        recipientDestHex: dst,
        isBroadcast: dst == 'ffffffffffffffffffffffffffffffff',
        wireHex: raw,
        createdAtS: nowS,
        lastAttemptS: 0,
      );
    }
    if (raw is Map) {
      final wireHex = raw['wireHex'] as String? ?? '';
      if (wireHex.isEmpty) return null;
      final nowS = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      return PendingDtnOutboxItem(
        packetId: (raw['packetId'] as num?)?.toInt() ??
            (CellFallMeshBridge.extractPacketIdFromWireHex(wireHex) ?? 0),
        recipientDestHex:
            (raw['recipientDestHex'] as String? ?? '').toLowerCase(),
        isBroadcast: (raw['isBroadcast'] as bool?) ?? false,
        wireHex: wireHex,
        createdAtS: (raw['createdAtS'] as num?)?.toInt() ?? nowS,
        lastAttemptS: (raw['lastAttemptS'] as num?)?.toInt() ?? 0,
        attempts: (raw['attempts'] as num?)?.toInt() ?? 0,
      );
    }
    return null;
  }
}

class WifiDirectPeerInfo {
  final String deviceName;
  final String deviceAddress;
  final int status;

  const WifiDirectPeerInfo({
    required this.deviceName,
    required this.deviceAddress,
    required this.status,
  });
}

class UdpPeerEndpoint {
  final InternetAddress address;
  final int port;

  const UdpPeerEndpoint(this.address, this.port);

  @override
  bool operator ==(Object other) =>
      other is UdpPeerEndpoint &&
      other.address.address == address.address &&
      other.port == port;

  @override
  int get hashCode => Object.hash(address.address, port);
}

/// Fail-closed atomic local node-seed, transfer-phrase, and DTN outbox persistence helper (`F-08`, `P2-09`, `P2-25`, `P2-33`).
class MeshLocalStore {
  static const int maxPersistedDtnFrames = 128;

  static CellFallMeshBridge loadOrCreateBridge({
    File? stateFile,
    String? explicitLibraryPath,
    String? keystoreSeedHex,
    String? keystorePhrase,
    bool omitPlaintextSeed = false,
  }) {
    String? savedSeedHex = keystoreSeedHex;
    String? savedPhrase = keystorePhrase;
    int savedAnnounceSeq = 1;
    List<PendingDtnOutboxItem> existingDtn = const <PendingDtnOutboxItem>[];

    if (stateFile != null && stateFile.existsSync()) {
      final Map<String, dynamic> decoded;
      try {
        final rawText = stateFile.readAsStringSync();
        final parsed = jsonDecode(rawText);
        if (parsed is! Map<String, dynamic>) {
          throw const CorruptNodeStateException('State JSON root is not an object');
        }
        decoded = parsed;
      } catch (e) {
        if (e is CorruptNodeStateException) rethrow;
        throw CorruptNodeStateException('Failed parsing ${stateFile.path}: $e');
      }

      if (savedSeedHex == null) {
        final keystoreSealed = (decoded['keystoreSealed'] as bool?) ?? false;
        final candidate = decoded['seedHex'] as String?;
        if (keystoreSealed && candidate == null) {
          throw CorruptNodeStateException(
            'AndroidKeyStore seed vault missing for sealed state ${stateFile.path} — refusing silent key reset',
          );
        }
        if (candidate == null ||
            candidate.length != 64 ||
            !RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(candidate)) {
          throw CorruptNodeStateException(
            'Invalid or corrupt 32-byte seedHex in ${stateFile.path} — refusing silent key reset',
          );
        }
        savedSeedHex = candidate;
        savedPhrase = decoded['transferPhrase'] as String?;
      }
      savedAnnounceSeq = (decoded['announceSeq'] as num?)?.toInt() ?? 1;

      final rawOutbox = decoded['pendingDtnEntries'] ?? decoded['pendingDtnWireHex'];
      if (rawOutbox is List) {
        existingDtn = rawOutbox
            .map(PendingDtnOutboxItem.fromJson)
            .whereType<PendingDtnOutboxItem>()
            .take(maxPersistedDtnFrames)
            .toList();
      }
    }

    final bridge = CellFallMeshBridge(
      explicitLibraryPath: explicitLibraryPath,
      seedHex: savedSeedHex,
      transferPhrase: savedPhrase,
      announceSeqFloor: savedAnnounceSeq,
    );

    if (stateFile != null && savedSeedHex == null) {
      saveState(
        stateFile: stateFile,
        seedHex: bridge.localNode.seedHex,
        transferPhrase: bridge.localNode.transferPhrase,
        announceSeq: bridge.localNode.announceSeq,
        pendingOutbox: existingDtn,
        omitPlaintextSeed: omitPlaintextSeed,
      );
    }
    return bridge;
  }

  static List<PendingDtnOutboxItem> loadPendingDtnOutbox(File? stateFile) {
    if (stateFile == null || !stateFile.existsSync()) {
      return <PendingDtnOutboxItem>[];
    }
    try {
      final decoded =
          jsonDecode(stateFile.readAsStringSync()) as Map<String, dynamic>;
      final list = decoded['pendingDtnEntries'] ?? decoded['pendingDtnWireHex'];
      if (list is List) {
        return list
            .map(PendingDtnOutboxItem.fromJson)
            .whereType<PendingDtnOutboxItem>()
            .take(maxPersistedDtnFrames)
            .toList();
      }
    } catch (_) {}
    return <PendingDtnOutboxItem>[];
  }

  static void saveState({
    required File stateFile,
    required String seedHex,
    required String transferPhrase,
    required int announceSeq,
    required List<PendingDtnOutboxItem> pendingOutbox,
    bool omitPlaintextSeed = false,
  }) {
    try {
      stateFile.parent.createSync(recursive: true);
      final bounded = pendingOutbox.length > maxPersistedDtnFrames
          ? pendingOutbox.sublist(pendingOutbox.length - maxPersistedDtnFrames)
          : pendingOutbox;
      final map = <String, dynamic>{
        'version': 3,
        'keystoreSealed': omitPlaintextSeed,
        'announceSeq': announceSeq,
        'pendingDtnEntries': bounded.map((e) => e.toJson()).toList(),
        'pendingDtnWireHex': bounded.map((e) => e.wireHex).toList(),
      };
      if (!omitPlaintextSeed) {
        map['seedHex'] = seedHex;
        map['transferPhrase'] = transferPhrase;
      }
      final payload = jsonEncode(map);
      final tmp = File('${stateFile.path}.tmp');
      tmp.writeAsStringSync(payload, flush: true);
      if (!Platform.isWindows) {
        try {
          Process.runSync('chmod', <String>['600', tmp.path]);
        } catch (_) {}
      }
      tmp.renameSync(stateFile.path);
    } catch (_) {}
  }
}

/// Multi-transport physical mesh coordinator unifying Dual-Role Android BLE GATT,
/// Wi-Fi Direct + UDP `19150` datagram bus, and `192.168.4.1` Relay WebSocket sync.
class MeshTransportController extends ChangeNotifier {
  static const MethodChannel _methodChannel =
      MethodChannel('com.yettibear.cellfall/transport');
  static const EventChannel _eventChannel =
      EventChannel('com.yettibear.cellfall/transport_events');

  static const int maxUdpPeers = 64;
  static const int maxPendingDtnFrames = 128;
  static const int maxContacts = 256;
  static const int maxMessages = 200;
  static const int maxUdpFrameBytes = 1400;
  static const int maxUdpPacketsPerIpPer5s = 24;
  static const int dtnRetryIntervalSeconds = 28;
  static const int dtnTtlSeconds = 24 * 3600;

  final CellFallMeshBridge bridge;
  final File? persistenceFile;
  final bool demoMode;
  String localAlias;

  // Live link states
  bool bleSupported = false;
  bool blePermissionsGranted = false;
  bool bleRunning = false;
  bool bleAdvertising = false;
  int blePeersConnected = 0;

  bool wifiDirectRunning = false;
  bool wifiDirectGroupFormed = false;
  String? wifiDirectGroupOwnerIp;
  bool captiveWifiBound = false;
  final List<WifiDirectPeerInfo> wifiDirectPeers = <WifiDirectPeerInfo>[];

  bool udpRunning = false;
  int udpBoundPort = 0;

  bool relayConnected = false;
  String relayWsUrl;
  int channelUtilPct = 0;
  String relayBatteryVolts = '--';
  int activeRepeaters = 0;
  int smsQuotaLeft = 3;

  // Pinned gateway Ed25519 bulletin signer (`P2-22`: never overwritten by `demoMode`)
  String? _pinnedGatewayEd25519Hex;
  String? _ephemeralDemoGatewayEd25519Hex;

  // Persistent store-and-forward local DTN outbox retained until verified `DeliveryAckReceipt` (`P2-09`)
  final List<PendingDtnOutboxItem> _pendingOutbox = <PendingDtnOutboxItem>[];
  List<String> get pendingDtnWireHex =>
      List<String>.unmodifiable(_pendingOutbox.map((e) => e.wireHex));

  final List<MeshContact> contacts = <MeshContact>[];
  final List<String> messages = <String>[];

  final List<String> operatorLog = <String>[
    '[RF] Wire v2 BLE + Wi-Fi P2P + 915 MHz SX1262 Multi-Transport Router ready.',
  ];

  StreamSubscription<dynamic>? _androidEventsSub;
  RawDatagramSocket? _udpSocket;
  final Set<UdpPeerEndpoint> _udpPeers = <UdpPeerEndpoint>{};
  final Map<String, List<int>> _udpIpRateBuckets = <String, List<int>>{};
  WebSocket? _relayWs;
  StreamSubscription<dynamic>? _relayWsSub;
  Timer? _dtnArqTimer;
  int _lastCustodySyncS = 0;
  bool _disposed = false;

  MeshTransportController({
    required this.bridge,
    this.localAlias = 'Citizen Mobile',
    String? initialRelayWsUrl,
    this.persistenceFile,
    this.demoMode = false,
  }) : relayWsUrl =
            initialRelayWsUrl ?? 'ws://${bridge.localNode.relayCaptiveHost}/ws' {
    _pendingOutbox.addAll(MeshLocalStore.loadPendingDtnOutbox(persistenceFile));
    if (persistenceFile != null) {
      _persistLocalState();
    }

    _dtnArqTimer = Timer.periodic(
      const Duration(seconds: 15),
      (_) => unawaited(_flushPendingDtnOutbox()),
    );

    if (demoMode) {
      channelUtilPct = 7;
      relayBatteryVolts = '3.34';
      activeRepeaters = 3;
      contacts.addAll(const <MeshContact>[
        MeshContact(
          alias: '[DEMO] Maya Lin (Family — Verified)',
          destHex: 'd69ed6b96ba800112233445566778899',
          x25519Hex:
              '4444444444444444444444444444444444444444444444444444444444444444',
          publicSubtitle: '3 hops • +4 dB SNR • Verified Phone Cert',
          seniorSubtitle: 'Connected via neighborhood radio',
          verified: true,
        ),
        MeshContact(
          alias: '[DEMO] David Chen (Out-of-Area SMS)',
          destHex: 'bb22cc33dd44ee55ff66778899001122',
          x25519Hex:
              '6666666666666666666666666666666666666666666666666666666666666666',
          publicSubtitle: 'Starlink 2-Way GSM-7 SMS Relay • 3/hr quota',
          seniorSubtitle: 'Routes automatically via neighborhood satellite text',
          verified: true,
          isOutOfTownSms: true,
          smsPhone: '+15035550142',
        ),
        MeshContact(
          alias: '[DEMO] Dan (Neighbor — Apt 4B)',
          destHex: 'aa11bb22cc33dd44ee55ff6677889900',
          x25519Hex:
              '5555555555555555555555555555555555555555555555555555555555555555',
          publicSubtitle: '1 hop • -3 dB SNR • Unverified Nearby (QoS P2)',
          seniorSubtitle: 'New neighbor connection nearby',
          verified: false,
        ),
      ]);
      _pushMessage(
        '[DEMO] Maya Lin (Family — Verified): Cell service is out across town—let us know your status over CellFall™!',
      );
      _pushMessage(
        '[DEMO] USGS / Multnomah EM: Burnside & Morrison bridges closed. Water & medical triage open at Lincoln High.',
      );
    } else {
      _pushMessage(
        'CellFall™ Off-Grid Radio ready. Enable BLE, Wi-Fi Direct, or sync with a 192.168.4.1 Relay to discover nearby contacts.',
      );
    }
  }

  static int _unixNowS() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

  /// P2-28: Appends to `messages` while enforcing a strict `<= 200` message ring cap.
  void _pushMessage(String line, {bool atTop = true}) {
    if (atTop) {
      messages.insert(0, line);
      while (messages.length > maxMessages) {
        messages.removeLast();
      }
    } else {
      messages.add(line);
      while (messages.length > maxMessages) {
        messages.removeAt(0);
      }
    }
  }

  void _persistLocalState() {
    final file = persistenceFile;
    if (file == null) return;
    MeshLocalStore.saveState(
      stateFile: file,
      seedHex: bridge.localNode.seedHex,
      transferPhrase: bridge.localNode.transferPhrase,
      announceSeq: bridge.currentAnnounceSeq(),
      pendingOutbox: _pendingOutbox,
      omitPlaintextSeed: Platform.isAndroid,
    );
    if (Platform.isAndroid) {
      // Seal seed inside AndroidKeyStore hardware-backed AES-GCM vault (`P2-25`).
      unawaited(_sealSeedInAndroidKeystore());
    }
  }

  Future<void> _sealSeedInAndroidKeystore() async {
    try {
      await _methodChannel.invokeMethod<bool>(
        'sealIdentitySeed',
        <String, dynamic>{
          'seedHex': bridge.localNode.seedHex,
          'transferPhrase': bridge.localNode.transferPhrase,
        },
      );
    } catch (_) {}
  }

  /// Queries Android's internal `context.filesDir` via `MethodChannel` so Android state never writes to `$HOME` or `/tmp` (`P2-25`).
  static Future<File> resolvePlatformStateFile() async {
    if (Platform.isAndroid) {
      try {
        final info = await _methodChannel
            .invokeMapMethod<String, dynamic>('getSecureStorageInfo');
        final filesDir = info?['filesDir'] as String?;
        if (filesDir != null && filesDir.isNotEmpty) {
          return File('$filesDir/cellfall_node_state_v3.json');
        }
      } catch (_) {}
    }
    final stateDir = Platform.environment['HOME'] ?? Directory.systemTemp.path;
    return File('$stateDir/.cellfall_node_state.json');
  }

  /// Opens or initializes the citizen's cryptographic node identity via AndroidKeyStore AES-256-GCM
  /// on Android (zero plaintext seed in `cellfall_node_state_v3.json`, `P2-25`) or `0600` local file on desktop.
  static Future<CellFallMeshBridge> loadOrCreateAndroidAwareBridge({
    File? stateFile,
  }) async {
    String? ksSeed;
    String? ksPhrase;
    if (Platform.isAndroid) {
      try {
        final vault = await _methodChannel
            .invokeMapMethod<String, dynamic>('openIdentitySeed');
        if (vault != null && vault['exists'] == true) {
          ksSeed = vault['seedHex'] as String?;
          ksPhrase = vault['transferPhrase'] as String?;
        }
      } on PlatformException catch (e) {
        if (e.code == 'CORRUPT_SEED_VAULT') {
          throw CorruptNodeStateException(
            'AndroidKeyStore seed vault failed integrity verification (${e.message})',
          );
        }
      }
    }

    final bridge = MeshLocalStore.loadOrCreateBridge(
      stateFile: stateFile,
      keystoreSeedHex: ksSeed,
      keystorePhrase: ksPhrase,
      omitPlaintextSeed: Platform.isAndroid,
    );

    if (Platform.isAndroid && ksSeed == null) {
      try {
        await _methodChannel.invokeMethod<bool>(
          'sealIdentitySeed',
          <String, dynamic>{
            'seedHex': bridge.localNode.seedHex,
            'transferPhrase': bridge.localNode.transferPhrase,
          },
        );
      } catch (_) {}
      if (stateFile != null) {
        MeshLocalStore.saveState(
          stateFile: stateFile,
          seedHex: bridge.localNode.seedHex,
          transferPhrase: bridge.localNode.transferPhrase,
          announceSeq: bridge.localNode.announceSeq,
          pendingOutbox: MeshLocalStore.loadPendingDtnOutbox(stateFile),
          omitPlaintextSeed: true,
        );
      }
    }
    return bridge;
  }

  @visibleForTesting
  int get authenticatedUdpPeerCount => _udpPeers.length;

  @visibleForTesting
  void injectRelayWsJsonForTest(String rawJson) => _handleRelayWsMessage(rawJson);

  void _recordAuthenticatedUdpPeer(InternetAddress address, int port) {
    final ep = UdpPeerEndpoint(address, port);
    if (_udpPeers.contains(ep)) return;
    if (_udpPeers.length >= maxUdpPeers) {
      _udpPeers.remove(_udpPeers.first);
    }
    _udpPeers.add(ep);
  }

  bool _allowUdpIpPacket(InternetAddress address) {
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final key = address.address;
    final list = _udpIpRateBuckets.putIfAbsent(key, () => <int>[]);
    list.removeWhere((t) => nowMs - t > 5000);
    if (list.length >= maxUdpPacketsPerIpPer5s) {
      return false;
    }
    list.add(nowMs);
    if (_udpIpRateBuckets.length > 256) {
      _udpIpRateBuckets.remove(_udpIpRateBuckets.keys.first);
    }
    return true;
  }

  int get activePhysicalLinkCount {
    int count = 0;
    if (bleRunning) count += 1;
    if (udpRunning || wifiDirectRunning) count += 1;
    if (relayConnected) count += 1;
    return count;
  }

  String buildStatusSummary({required bool seniorMode}) {
    if (seniorMode) {
      if (relayConnected || blePeersConnected > 0 || wifiDirectGroupFormed) {
        return '✓ Connected to Neighborhood Radio — Working while cell towers are down';
      }
      return 'Off-Grid Standby — Saving messages safely until a nearby radio connects';
    }
    final parts = <String>[
      if (relayConnected)
        'Relay Connected ($activeRepeaters Repeaters • ${relayBatteryVolts == "--" ? "No RF Vbat" : "${relayBatteryVolts}V"})'
      else if (bleRunning || udpRunning)
        'BLE Peers: $blePeersConnected • UDP:${udpRunning ? udpBoundPort : "off"}'
      else
        'Offline Standby (DTN Unacked: ${_pendingOutbox.length})',
      '$channelUtilPct% Airtime',
      'Starlink SMS ($smsQuotaLeft/hr)',
    ];
    return parts.join(' • ');
  }

  void _log(String entry) {
    operatorLog.insert(0, entry);
    if (operatorLog.length > 80) {
      operatorLog.removeLast();
    }
  }

  void _safeNotify() {
    if (!_disposed) {
      notifyListeners();
    }
  }

  // ---------------------------------------------------------------------------
  // 1. Native Android BLE GATT + Wi-Fi Direct Platform Channel
  // ---------------------------------------------------------------------------

  Future<void> attachAndroidEventStream() async {
    if (_androidEventsSub != null) return;
    try {
      _androidEventsSub =
          _eventChannel.receiveBroadcastStream().listen(_handleAndroidEvent,
              onError: (_) {
        bleSupported = false;
      });
    } on MissingPluginException {
      bleSupported = false;
    } catch (_) {
      bleSupported = false;
    }
  }

  Future<bool> startAndroidBleAndWifiDirect({bool requestPerms = true}) async {
    await attachAndroidEventStream();
    try {
      final status =
          await _methodChannel.invokeMapMethod<String, dynamic>('getStatus');
      if (status != null) {
        bleSupported = true;
        blePermissionsGranted = (status['permissionsGranted'] as bool?) ?? false;
        final locRequiredAndOff =
            (status['locationToggleRequiredButDisabled'] as bool?) ?? false;
        if (locRequiredAndOff) {
          _log('[ANDROID] Enable system Location toggle for Android <= 12 BLE/Wi-Fi P2P scan.');
        }
      }
      if (requestPerms && !blePermissionsGranted) {
        final granted =
            await _methodChannel.invokeMethod<bool>('requestPermissions');
        blePermissionsGranted = granted ?? false;
      }
      final bleOk = await _methodChannel.invokeMethod<bool>(
            'startBleMesh',
            <String, dynamic>{
              'nodeSummary':
                  '${bridge.localNode.brandName}:${bridge.localNode.destinationId.substring(0, 12)}',
            },
          ) ??
          false;
      final p2pOk =
          await _methodChannel.invokeMethod<bool>('startWifiDirect') ?? false;

      bleRunning = bleOk;
      wifiDirectRunning = p2pOk;
      _log(
          '[ANDROID] BLE GATT=${bleOk ? "ON" : "OFF"} • Wi-Fi Direct=${p2pOk ? "DISCOVERING" : "OFF"}');
      _safeNotify();

      if (bleOk) {
        await broadcastSignedAnnounce();
        await _pullCustodySyncIfDue();
      }
      return bleOk || p2pOk;
    } on MissingPluginException {
      bleSupported = false;
      _log('[BLE] Native Android BLE channel unavailable on desktop host.');
      _safeNotify();
      return false;
    } catch (e) {
      _log('[BLE] Android radio start error: $e');
      _safeNotify();
      return false;
    }
  }

  Future<void> stopAndroidBleAndWifiDirect() async {
    try {
      await _methodChannel.invokeMethod<bool>('stopBleMesh');
      await _methodChannel.invokeMethod<bool>('stopWifiDirect');
    } catch (_) {}
    bleRunning = false;
    bleAdvertising = false;
    blePeersConnected = 0;
    wifiDirectRunning = false;
    wifiDirectGroupFormed = false;
    _safeNotify();
  }

  Future<bool> connectWifiDirectPeer(String deviceAddress) async {
    try {
      final ok = await _methodChannel.invokeMethod<bool>(
            'connectWifiDirectPeer',
            <String, dynamic>{'deviceAddress': deviceAddress},
          ) ??
          false;
      if (ok) {
        _log('[WIFI-P2P] Initiated Wi-Fi Direct link -> $deviceAddress');
        _safeNotify();
      }
      return ok;
    } catch (_) {
      return false;
    }
  }

  Future<void> setCaptiveWifiBinding(bool enable) async {
    try {
      await _methodChannel.invokeMethod<bool>(
        'bindCaptiveWifi',
        <String, dynamic>{
          'enable': enable,
          'ssid': 'Emergency-Text-Network',
        },
      );
      captiveWifiBound = enable;
      _safeNotify();
    } catch (_) {}
  }

  void _handleAndroidEvent(dynamic raw) {
    if (raw is! Map) return;
    final event = Map<String, dynamic>.from(raw);
    final type = event['type'] as String? ?? '';

    switch (type) {
      case 'ble_state':
        bleRunning = (event['running'] as bool?) ?? bleRunning;
        blePeersConnected =
            (event['peers'] as num?)?.toInt() ?? blePeersConnected;
        _safeNotify();
        break;
      case 'ble_advertising':
        bleAdvertising = (event['active'] as bool?) ?? false;
        _safeNotify();
        break;
      case 'ble_peer_connected':
        blePeersConnected =
            (event['peers'] as num?)?.toInt() ?? (blePeersConnected + 1);
        final addr = event['address'] as String? ?? 'peer';
        final mtu = (event['mtu'] as num?)?.toInt() ?? 23;
        _log('[BLE] Connected $addr (ATT MTU $mtu B) -> exchanging Announce & CustodySync');
        _safeNotify();
        unawaited(broadcastSignedAnnounce());
        unawaited(_pullCustodySyncIfDue());
        unawaited(_flushPendingDtnOutbox(forceImmediate: true));
        break;
      case 'ble_peer_disconnected':
        blePeersConnected = (event['peers'] as num?)?.toInt() ?? 0;
        _safeNotify();
        break;
      case 'wifi_p2p_peers':
        final list = event['peers'] as List<dynamic>? ?? const <dynamic>[];
        wifiDirectPeers
          ..clear()
          ..addAll(list.whereType<Map>().map((m) {
            return WifiDirectPeerInfo(
              deviceName: (m['deviceName'] as String?) ?? 'Neighbor Phone',
              deviceAddress: (m['deviceAddress'] as String?) ?? '',
              status: (m['status'] as num?)?.toInt() ?? 0,
            );
          }));
        _safeNotify();
        break;
      case 'wifi_p2p_connected':
        wifiDirectGroupFormed = (event['groupFormed'] as bool?) ?? false;
        wifiDirectGroupOwnerIp = event['groupOwnerIp'] as String?;
        if (wifiDirectGroupOwnerIp != null) {
          final ip = InternetAddress.tryParse(wifiDirectGroupOwnerIp!);
          if (ip != null) {
            _recordAuthenticatedUdpPeer(
                ip,
                udpBoundPort > 0
                    ? udpBoundPort
                    : bridge.localNode.wifiP2pPort);
          }
        }
        _log('[WIFI-P2P] Group formed (GO: ${wifiDirectGroupOwnerIp ?? "local"})');
        _safeNotify();
        unawaited(broadcastSignedAnnounce());
        unawaited(_pullCustodySyncIfDue());
        unawaited(_flushPendingDtnOutbox(forceImmediate: true));
        break;
      case 'captive_wifi_bound':
        captiveWifiBound = (event['bound'] as bool?) ?? false;
        _log('[WIFI] Captive AP ("Emergency-Text-Network") socket binding: $captiveWifiBound');
        _safeNotify();
        break;
      case 'rx_wire_frame':
        final wireHex = event['wireHex'] as String? ?? '';
        final via = event['transport'] as String? ?? 'ble';
        if (wireHex.isNotEmpty) {
          handleInboundWireHex(wireHex, transportLabel: via.toUpperCase());
        }
        break;
    }
  }

  // ---------------------------------------------------------------------------
  // 2. Local Subnet / Wi-Fi Direct / HaLow UDP `19150` Mesh Bus (`P2-27`)
  // ---------------------------------------------------------------------------

  Future<int> startUdpMesh({
    int? port,
    InternetAddress? bindAddress,
    bool enableBroadcast = true,
  }) async {
    if (_udpSocket != null) return udpBoundPort;
    final targetPort = port ?? bridge.localNode.wifiP2pPort;
    try {
      final sock = await RawDatagramSocket.bind(
        bindAddress ?? InternetAddress.anyIPv4,
        targetPort,
        reuseAddress: true,
      );
      if (enableBroadcast) {
        try {
          sock.broadcastEnabled = true;
        } catch (_) {}
      }
      _udpSocket = sock;
      udpRunning = true;
      udpBoundPort = sock.port;

      sock.listen((RawSocketEvent evt) {
        if (evt == RawSocketEvent.read) {
          final dg = sock.receive();
          // P2-27: Drop empty or > 1400B datagrams & enforce per-IP rate cap BEFORE FFI!
          if (dg == null || dg.data.isEmpty || dg.data.length > maxUdpFrameBytes) {
            return;
          }
          if (!_allowUdpIpPacket(dg.address)) {
            return;
          }
          final authenticated = handleInboundWireHex(
            _bytesToHex(dg.data),
            transportLabel: 'UDP:${dg.port}',
          );
          // P2-27: Record UDP peer endpoint STRICTLY AFTER cryptographic FFI validation succeeds!
          if (authenticated) {
            _recordAuthenticatedUdpPeer(dg.address, dg.port);
          }
        }
      });

      _log('[UDP] High-BW 1400B Mesh socket listening on UDP port $udpBoundPort');
      _safeNotify();
      await broadcastSignedAnnounce();
      await _flushPendingDtnOutbox(forceImmediate: true);
      return udpBoundPort;
    } catch (e) {
      _log('[UDP] Failed to bind UDP port $targetPort: $e');
      _safeNotify();
      return 0;
    }
  }

  void addExplicitUdpPeer(InternetAddress address, int port) {
    _recordAuthenticatedUdpPeer(address, port);
  }

  Future<void> stopUdpMesh() async {
    _udpSocket?.close();
    _udpSocket = null;
    udpRunning = false;
    udpBoundPort = 0;
    _udpPeers.clear();
    _udpIpRateBuckets.clear();
    _safeNotify();
  }

  int _transmitUdpBytes(Uint8List raw, {bool includeBroadcast = true}) {
    final sock = _udpSocket;
    if (sock == null || raw.length > maxUdpFrameBytes) return 0;
    int sent = 0;
    for (final ep in _udpPeers) {
      try {
        if (sock.send(raw, ep.address, ep.port) > 0) {
          sent += 1;
        }
      } catch (_) {}
    }
    if (includeBroadcast && sock.broadcastEnabled) {
      try {
        final bcastPort =
            udpBoundPort > 0 ? udpBoundPort : bridge.localNode.wifiP2pPort;
        if (sock.send(
                raw, InternetAddress('255.255.255.255'), bcastPort) >
            0) {
          sent += 1;
        }
      } catch (_) {}
    }
    return sent;
  }

  // ---------------------------------------------------------------------------
  // 3. `192.168.4.1` Heltec V3 Captive-Portal / `mesh-gateway` WebSocket Sync
  // ---------------------------------------------------------------------------

  Future<bool> connectRelayWebSocket({String? url}) async {
    await disconnectRelayWebSocket();
    if (url != null && url.trim().isNotEmpty) {
      relayWsUrl = url.trim();
    }

    if (Platform.isAndroid &&
        relayWsUrl.contains(bridge.localNode.relayCaptiveHost)) {
      await setCaptiveWifiBinding(true);
    }

    try {
      final ws = await WebSocket.connect(relayWsUrl)
          .timeout(const Duration(seconds: 4));
      _relayWs = ws;
      relayConnected = true;
      _log('[RELAY] Connected to $relayWsUrl -> syncing mesh state');
      _safeNotify();

      _relayWsSub = ws.listen(
        _handleRelayWsMessage,
        onDone: () {
          relayConnected = false;
          _relayWs = null;
          _log('[RELAY] Disconnected from $relayWsUrl');
          _safeNotify();
        },
        onError: (_) {
          relayConnected = false;
          _relayWs = null;
          _safeNotify();
        },
      );

      ws.add(jsonEncode(<String, dynamic>{
        'type': 'register_portal_client',
        'destHex': bridge.localNode.destinationId,
        'ed25519Hex': bridge.localNode.ed25519PubHex,
        'x25519Hex': bridge.localNode.x25519PubHex,
      }));
      await _flushPendingDtnOutbox(forceImmediate: true);
      return true;
    } catch (e) {
      relayConnected = false;
      _log('[RELAY] Offline ($relayWsUrl unreachable — retaining in local DTN)');
      _safeNotify();
      return false;
    }
  }

  Future<void> disconnectRelayWebSocket() async {
    await _relayWsSub?.cancel();
    _relayWsSub = null;
    try {
      await _relayWs?.close();
    } catch (_) {}
    _relayWs = null;
    relayConnected = false;
    _safeNotify();
  }

  void _handleRelayWsMessage(dynamic raw) {
    if (raw is! String) return;
    Map<String, dynamic> msg;
    try {
      msg = jsonDecode(raw) as Map<String, dynamic>;
    } catch (_) {
      return;
    }
    final type = msg['type'] as String? ?? '';

    switch (type) {
      case 'mesh_state':
        final serverDemo = (msg['demoMode'] as bool?) ?? false;
        channelUtilPct =
            (msg['channelUtilPct'] as num?)?.toInt() ?? channelUtilPct;
        final batt = msg['batteryVolts'];
        relayBatteryVolts = (batt is String && batt.isNotEmpty) ? batt : '--';
        activeRepeaters =
            (msg['activeRepeaters'] as num?)?.toInt() ?? activeRepeaters;

        // P2-22: Pin gateway Ed25519 bulletin signer on first non-demo use; never let demoMode overwrite it!
        final gwEd = (msg['gatewayEd25519Hex'] as String? ?? '').toLowerCase();
        if (gwEd.length == 64) {
          if (serverDemo) {
            _ephemeralDemoGatewayEd25519Hex = gwEd;
          } else {
            _pinnedGatewayEd25519Hex ??= gwEd;
          }
        }

        final peersList = msg['peers'] as List<dynamic>? ?? const <dynamic>[];
        for (final item in peersList.whereType<Map>()) {
          final destHex = (item['destHex'] as String? ?? '').toLowerCase();
          final xHex = (item['x25519Hex'] as String? ?? '').toLowerCase();
          final alias = item['alias'] as String? ?? 'Mesh Node';
          final hops = (item['hops'] as num?)?.toInt() ?? 1;
          final snr = (item['snrDb'] as num?)?.toInt() ?? 0;
          if (destHex.length == 32 && xHex.length == 64) {
            // P2-10: Never overwrite any existing contact's `x25519Hex` from untrusted relay JSON!
            _upsertDiscoveredContact(
              MeshContact(
                alias: alias,
                destHex: destHex,
                x25519Hex: xHex,
                publicSubtitle:
                    '$hops hop${hops == 1 ? "" : "s"} • ${snr >= 0 ? "+$snr" : "$snr"} dB SNR • Discovered via Relay',
                seniorSubtitle: 'Connected via neighborhood radio',
                verified: false,
              ),
            );
          }
        }

        // P2-22: Verify `signedPayloadHex` via FFI and render ONLY cryptographically verified bulletin text!
        final activeGwEd =
            _pinnedGatewayEd25519Hex ?? _ephemeralDemoGatewayEd25519Hex;
        final bulls = msg['bulletins'] as List<dynamic>? ?? const <dynamic>[];
        if (activeGwEd != null && activeGwEd.length == 64) {
          for (final b in bulls.whereType<Map>()) {
            final signedHex = b['signedPayloadHex'] as String? ?? '';
            if (signedHex.isEmpty) continue;
            final verifiedText = bridge.verifyBulletin(
              gatewayEd25519Hex: activeGwEd,
              signedPayloadHex: signedHex,
            );
            if (verifiedText != null &&
                verifiedText.isNotEmpty &&
                !messages.contains(verifiedText)) {
              _pushMessage(verifiedText, atTop: false);
            }
          }
        }
        _safeNotify();
        break;

      case 'rx_wire_frame':
        final wireHex = msg['wireHex'] as String? ?? '';
        final senderAlias = msg['senderAlias'] as String?;
        // P2-10: NEVER insert or overwrite contact `x25519Hex` from unauthenticated `rx_wire_frame` JSON!
        // Only use an already-pinned contact key (or explicit key if brand-new unknown peer AND AEAD decrypts).
        final senderDest = (msg['senderDestHex'] as String?)?.toLowerCase();
        final senderX = (msg['senderX25519Hex'] as String? ?? '').toLowerCase();
        String? candidateX;
        if (senderDest != null && senderDest.length == 32) {
          final idx = contacts
              .indexWhere((c) => c.destHex.toLowerCase() == senderDest);
          if (idx >= 0) {
            candidateX = contacts[idx].x25519Hex;
          } else if (senderX.length == 64) {
            candidateX = senderX;
          }
        }
        if (wireHex.isNotEmpty) {
          handleInboundWireHex(
            wireHex,
            explicitSenderX25519Hex: candidateX,
            explicitSenderAlias: senderAlias,
            transportLabel: 'LORA-RELAY',
          );
        }
        break;

      case 'relay_unavailable':
        final reason = msg['reason'] as String? ?? 'NO RF LINK ATTACHED';
        _log('[RELAY-UNAVAILABLE] $reason (frame retained in local DTN outbox)');
        _safeNotify();
        break;

      case 'rf_tx_queued':
        final toaMs = (msg['toaMs'] as num?)?.toInt() ?? 0;
        final isBcast = (msg['isBroadcast'] as bool?) ?? false;
        final pktId = (msg['packetId'] as num?)?.toInt();
        if (isBcast && pktId != null) {
          _pendingOutbox.removeWhere((e) => e.isBroadcast && e.packetId == pktId);
          _persistLocalState();
        }
        _log('[RF-TX] Relay dispatched frame to 915 MHz LoRa (ToA ${toaMs}ms)');
        _safeNotify();
        break;

      case 'delivery_ack':
        // P2-09 & P2-12: Release DTN outbox entry STRICTLY when FFI cryptographically verifies the 148B receipt!
        final hops = (msg['hops'] as num?)?.toInt() ?? 1;
        final toaMs = (msg['toaMs'] as num?)?.toInt() ?? 0;
        final receiptHex = msg['receiptHex'] as String? ?? '';
        final rcptHex = (msg['recipientHex'] as String? ?? '').toLowerCase();
        final pktId = (msg['packetId'] as num?)?.toInt();
        if (pktId != null && receiptHex.length == 296) {
          _confirmOutboxDeliveryIfValid(
            ackedPacketId: pktId,
            recipientDestHex: rcptHex,
            receiptHex: receiptHex,
            hops: hops,
            viaLabel: 'RELAY (ToA ${toaMs}ms)',
          );
        }
        break;

      case 'sms_relay_result':
        smsQuotaLeft =
            (msg['quotaRemaining'] as num?)?.toInt() ?? smsQuotaLeft;
        final note = msg['message'] as String? ?? 'Starlink SMS updated';
        _log('[STARLINK-SMS] $note ($smsQuotaLeft/hr left)');
        _safeNotify();
        break;

      case 'inbound_sms_reply':
        final dst = (msg['destinationHex'] as String? ?? '').toLowerCase();
        final replyMsg = msg['message'] as String? ?? '';
        if (dst == bridge.localNode.destinationId.toLowerCase() &&
            replyMsg.isNotEmpty) {
          _pushMessage('[Starlink SMS Reply]: $replyMsg');
          _safeNotify();
        }
        break;
    }
  }

  // ---------------------------------------------------------------------------
  // 4. Unified Cryptographic Dispatch, Discovery, Bounded LRU & DTN Custody
  // ---------------------------------------------------------------------------

  /// P2-10 & P2-28: Keys contacts strictly by `destHex`, REJECTS any key mutation (`x25519Hex` change)
  /// for an already-known `destHex` (verified OR unverified!), and enforces a `<= 256` LRU cap preserving verified contacts.
  void _upsertDiscoveredContact(MeshContact incoming) {
    final normalizedDest = incoming.destHex.toLowerCase();
    if (normalizedDest == bridge.localNode.destinationId.toLowerCase()) return;

    final existingIdx =
        contacts.indexWhere((c) => c.destHex.toLowerCase() == normalizedDest);
    if (existingIdx >= 0) {
      final current = contacts[existingIdx];
      // P2-10: Because DestinationId = BLAKE3(ed25519_pub || x25519_pub)[0..16], a peer's X25519 key
      // is cryptographically immutable! Reject any attempt to substitute a different `x25519Hex`!
      if (current.x25519Hex.toLowerCase() != incoming.x25519Hex.toLowerCase()) {
        _log(
            '[SECURITY] Blocked X25519 key-substitution attempt for $normalizedDest');
        return;
      }
      final updated = current.copyWith(
        alias: current.verified ? current.alias : incoming.alias,
        publicSubtitle: incoming.publicSubtitle,
        seniorSubtitle: incoming.seniorSubtitle,
      );
      contacts.removeAt(existingIdx);
      contacts.add(updated);
      return;
    }

    if (contacts.length >= maxContacts) {
      final evictIdx =
          contacts.indexWhere((c) => !c.verified && !c.isOutOfTownSms);
      if (evictIdx < 0) {
        return;
      }
      contacts.removeAt(evictIdx);
    }
    contacts.add(incoming);
  }

  void _confirmOutboxDeliveryIfValid({
    required int ackedPacketId,
    required String recipientDestHex,
    required String receiptHex,
    required int hops,
    required String viaLabel,
  }) {
    final idx = _pendingOutbox.indexWhere(
      (e) =>
          !e.isBroadcast &&
          e.packetId == ackedPacketId &&
          (recipientDestHex.isEmpty ||
              e.recipientDestHex == recipientDestHex.toLowerCase()),
    );
    if (idx < 0) return;

    final entry = _pendingOutbox[idx];
    final verifiedPid = bridge.verifyDeliveryAck(
      receiptHex: receiptHex,
      expectedRecipientDestHex: entry.recipientDestHex,
      storedWireHex: entry.wireHex,
    );
    if (verifiedPid == entry.packetId) {
      _pendingOutbox.removeAt(idx);
      _persistLocalState();
      _log(
          '[ACK-VERIFIED/$viaLabel] Ed25519 DeliveryAckReceipt verified for packet #${entry.packetId} ($hops hops)');
      _safeNotify();
    } else {
      _log(
          '[SECURITY] Rejected forged DeliveryAckReceipt for packet #${entry.packetId}');
    }
  }

  Future<void> _pullCustodySyncIfDue() async {
    final nowS = _unixNowS();
    if (nowS - _lastCustodySyncS < 65) return;
    _lastCustodySyncS = nowS;
    final syncHex = bridge.buildCustodySyncHex();
    if (syncHex.isNotEmpty) {
      await _fanOutWireHex(syncHex, sendToRelayWs: false);
    }
  }

  Future<void> broadcastSignedAnnounce() async {
    final wireHex = bridge.buildAnnounceHex(alias: localAlias);
    if (wireHex.isEmpty) return;
    _persistLocalState();
    await _fanOutWireHex(wireHex, sendToRelayWs: false);
  }

  Future<String> broadcastTriage({
    required int triageCode,
    required String headline,
    int latE6 = 0,
    int lonE6 = 0,
  }) async {
    final wireHex = bridge.buildSosHex(
      triageCode: triageCode,
      latE6: latE6,
      lonE6: lonE6,
      note: headline,
    );

    int linksUsed = 0;
    if (wireHex.isNotEmpty) {
      linksUsed = await _fanOutWireHex(wireHex, isSos: true);
      if (linksUsed == 0) {
        _enqueueDtnOutbox(
          wireHex: wireHex,
          recipientDestHex: 'ffffffffffffffffffffffffffffffff',
          isBroadcast: true,
          attemptedNow: false,
        );
      }
    }

    final summary = linksUsed > 0
        ? '✓ Transmitted SOS: "$headline" across $linksUsed live radio link(s).'
        : 'Queued SOS: "$headline" in local DTN outbox (will transmit on next radio link).';
    _pushMessage(summary);
    _log(
      linksUsed > 0
          ? '[TX P0_SOS] Dispatched ${wireHex.length ~/ 2}B signed Triage frame across $linksUsed live radio link(s)'
          : '[DTN QUEUED P0_SOS] Stored ${wireHex.length ~/ 2}B signed Triage frame for next radio contact',
    );
    _safeNotify();
    return summary;
  }

  void _enqueueDtnOutbox({
    required String wireHex,
    required String recipientDestHex,
    required bool isBroadcast,
    required bool attemptedNow,
  }) {
    if (wireHex.isEmpty) return;
    final pid = CellFallMeshBridge.extractPacketIdFromWireHex(wireHex) ?? 0;
    final nowS = _unixNowS();
    if (_pendingOutbox.any((e) => e.packetId == pid && e.wireHex == wireHex)) {
      return;
    }
    if (_pendingOutbox.length >= maxPendingDtnFrames) {
      _pendingOutbox.removeAt(0);
    }
    _pendingOutbox.add(
      PendingDtnOutboxItem(
        packetId: pid,
        recipientDestHex: recipientDestHex.toLowerCase(),
        isBroadcast: isBroadcast,
        wireHex: wireHex,
        createdAtS: nowS,
        lastAttemptS: attemptedNow ? nowS : 0,
        attempts: attemptedNow ? 1 : 0,
      ),
    );
    _persistLocalState();
  }

  Future<String?> sendDirectMessage({
    required MeshContact peer,
    required String rawText,
    required bool seniorMode,
  }) async {
    final text = rawText.trim();
    if (text.isEmpty) return null;

    if (peer.isOutOfTownSms) {
      final phone = peer.smsPhone?.trim() ?? '';
      if (phone.isEmpty) {
        final noPhone =
            'To ${peer.alias}: Cannot send SMS — no recipient phone number configured.';
        _pushMessage(noPhone);
        _safeNotify();
        return noPhone;
      }
      if (smsQuotaLeft <= 0) return null;
      if (!relayConnected || _relayWs == null) {
        final offlineNotice =
            'To ${peer.alias}: "$text" — Cannot send Starlink SMS while disconnected from a Gateway Relay.';
        _pushMessage(offlineNotice);
        _log('[TX SMS] Offline — connect to a Starlink Gateway Relay to send carrier SMS');
        _safeNotify();
        return offlineNotice;
      }

      final signedJson = bridge.buildSignedSmsRelayJson(
        toPhone: phone,
        body: text,
      );
      _relayWs!.add(signedJson);
      final summary =
          'To ${peer.alias}: "$text" — ✓ Submitted Ed25519 + 16-bit PoW Starlink SMS request to Gateway.';
      _pushMessage(summary);
      _log('[TX SMS] Sent Ed25519 + PoW tx_sms_relay -> ${peer.alias}');
      _safeNotify();
      return summary;
    }

    final wireHex = bridge.sealDirectMessage(
      recipientDestHex: peer.destHex,
      recipientX25519Hex: peer.x25519Hex,
      plaintext: text,
      qosLevel: peer.verified ? 1 : 2,
    );

    final linksUsed = await _fanOutWireHex(wireHex);
    // P2-09: ALWAYS retain unicast DMs in `_pendingOutbox` until a destination-signed `DeliveryAckReceipt`
    // is cryptographically verified — never discard outbox custody on an unconfirmed UDP/BLE broadcast!
    if (wireHex.isNotEmpty) {
      _enqueueDtnOutbox(
        wireHex: wireHex,
        recipientDestHex: peer.destHex,
        isBroadcast: false,
        attemptedNow: linksUsed > 0,
      );
    }

    final String summary;
    if (linksUsed > 0) {
      summary = seniorMode
          ? 'To ${peer.alias}: "$text" — ✓ Sent to neighborhood radio (held safely until delivery is confirmed).'
          : 'To ${peer.alias}: "$text" — ✓ Dispatched (${wireHex.length ~/ 2}B Wire v2 AEAD across $linksUsed link(s); awaiting signed ACK).';
      _log(
          '[TX -> ${peer.alias}] Dispatched ${wireHex.length ~/ 2}B across $linksUsed link(s) (retained in ARQ outbox)');
    } else {
      summary = seniorMode
          ? 'To ${peer.alias}: "$text" — Saved safely on your phone (will send automatically when a radio connects).'
          : 'To ${peer.alias}: "$text" — Queued in local DTN outbox (${wireHex.length ~/ 2}B Wire v2 AEAD).';
      _log('[DTN QUEUED -> ${peer.alias}] Stored ${wireHex.length ~/ 2}B in persistent outbox');
    }
    _pushMessage(summary);
    _safeNotify();
    return summary;
  }

  Future<int> _fanOutWireHex(
    String wireHex, {
    bool isSos = false,
    bool sendToRelayWs = true,
  }) async {
    if (wireHex.isEmpty) return 0;
    int links = 0;

    if (bleRunning) {
      try {
        final bleCount = await _methodChannel.invokeMethod<int>(
              'txBleFrame',
              <String, dynamic>{'wireHex': wireHex},
            ) ??
            0;
        if (bleCount > 0) links += 1;
      } catch (_) {}
    }

    if (udpRunning) {
      final raw = _hexToBytes(wireHex);
      if (raw != null && _transmitUdpBytes(raw) > 0) {
        links += 1;
      }
    }

    if (sendToRelayWs && relayConnected && _relayWs != null) {
      try {
        if (isSos) {
          _relayWs!.add(jsonEncode(<String, dynamic>{
            'type': 'tx_sos_frame',
            'wireHex': wireHex,
          }));
        } else {
          _relayWs!.add(jsonEncode(<String, dynamic>{
            'type': 'tx_wire_frame',
            'wireHex': wireHex,
            'senderX25519Hex': bridge.localNode.x25519PubHex,
          }));
        }
        links += 1;
      } catch (_) {}
    }

    return links;
  }

  /// P2-09: Retries due unacknowledged outbox frames without deleting unicast DMs until verified `DeliveryAckReceipt`.
  Future<void> _flushPendingDtnOutbox({bool forceImmediate = false}) async {
    if (_pendingOutbox.isEmpty) return;
    final nowS = _unixNowS();
    _pendingOutbox.removeWhere((e) => nowS - e.createdAtS > dtnTtlSeconds);

    int retried = 0;
    final toRemoveBroadcasts = <PendingDtnOutboxItem>[];
    for (final item in List<PendingDtnOutboxItem>.from(_pendingOutbox)) {
      final due = forceImmediate
          ? (item.attempts == 0 || nowS - item.lastAttemptS >= 5)
          : (nowS - item.lastAttemptS >= dtnRetryIntervalSeconds);
      if (!due || item.attempts >= 8) continue;

      final sent = await _fanOutWireHex(item.wireHex, isSos: item.isBroadcast);
      if (sent > 0) {
        item.lastAttemptS = nowS;
        item.attempts += 1;
        retried += 1;
        if (item.isBroadcast && item.attempts >= 2) {
          toRemoveBroadcasts.add(item);
        }
      }
    }
    if (toRemoveBroadcasts.isNotEmpty) {
      _pendingOutbox.removeWhere(toRemoveBroadcasts.contains);
    }
    if (retried > 0 || toRemoveBroadcasts.isNotEmpty) {
      _persistLocalState();
      _log(
          '[DTN-ARQ] Transmitted $retried unacknowledged frame(s) (${_pendingOutbox.length} awaiting signed ACK)');
      _safeNotify();
    }
  }

  /// Processes any inbound `Wire v2` (`48B` header) frame; returns `true` iff cryptographically authenticated (`P2-27`).
  bool handleInboundWireHex(
    String wireHex, {
    String? explicitSenderX25519Hex,
    String? explicitSenderAlias,
    String transportLabel = 'MESH',
  }) {
    String senderX = '';
    String? senderAlias = explicitSenderAlias;
    if (wireHex.length >= 96) {
      final sourceDestHex = wireHex.substring(64, 96).toLowerCase();
      final idx =
          contacts.indexWhere((c) => c.destHex.toLowerCase() == sourceDestHex);
      if (idx >= 0) {
        // P2-10: Always prefer pinned contact `x25519Hex` over untrusted explicit metadata!
        senderX = contacts[idx].x25519Hex;
        senderAlias ??= contacts[idx].alias;
      } else if (explicitSenderX25519Hex != null) {
        senderX = explicitSenderX25519Hex;
      }
    }

    final info = bridge.inspectFrame(
      wireFrameHex: wireHex,
      knownSenderX25519Hex: senderX,
    );
    if (info['valid'] != true) {
      return false;
    }
    if (info['duplicate'] == true) {
      return true;
    }

    final frameType = info['frameType'] as String? ?? '';
    final hops = (info['hops'] as num?)?.toInt() ?? 1;
    final sourceHex = (info['sourceHex'] as String? ?? '').toLowerCase();

    if (frameType == 'announce') {
      final alias = info['alias'] as String? ?? 'Nearby Peer';
      final xHex = (info['x25519PubHex'] as String? ?? '').toLowerCase();
      if (sourceHex.length == 32 && xHex.length == 64) {
        _upsertDiscoveredContact(
          MeshContact(
            alias: alias,
            destHex: sourceHex,
            x25519Hex: xHex,
            publicSubtitle:
                '$hops hop${hops == 1 ? "" : "s"} • Live $transportLabel Peer (Ed25519 + SEAD Verified)',
            seniorSubtitle: 'Connected nearby on $transportLabel radio',
            verified: false,
          ),
        );
        _log('[DISCOVERY/$transportLabel] Verified Ed25519+SEAD Announce from "$alias"');
        _safeNotify();
      }
    } else if (frameType == 'sos') {
      final note = info['note'] as String? ?? 'Emergency Check-In';
      final who = senderAlias ??
          (sourceHex.length >= 8 ? 'Node ${sourceHex.substring(0, 8)}' : 'Neighbor');
      final line =
          '[$transportLabel SOS • $hops hop${hops == 1 ? "" : "s"}] $who: $note';
      _pushMessage(line);
      _log('[RX SIGNED P0_SOS/$transportLabel] $who -> "$note"');
      _safeNotify();
    } else if (frameType == 'unicast' && info['isForMe'] == true) {
      final decrypted = info['decryptedUtf8'] as String?;
      if (decrypted != null && decrypted.isNotEmpty) {
        final who = senderAlias ??
            (sourceHex.length >= 8 ? 'Node ${sourceHex.substring(0, 8)}' : 'Peer');
        _pushMessage('$who: $decrypted');
        _log(
            '[RX E2EE/$transportLabel] Decrypted DM from $who ($hops hop${hops == 1 ? "" : "s"})');
        _safeNotify();
      }
      // P2-09: Emit destination-signed `DeliveryAckReceipt` back to sender!
      final ackWireHex = info['ackWireHex'] as String?;
      if (ackWireHex != null && ackWireHex.isNotEmpty) {
        unawaited(_fanOutWireHex(ackWireHex));
      }
    } else if (frameType == 'delivery_ack' && info['isForMe'] == true) {
      final ackedId = (info['ackedPacketId'] as num?)?.toInt();
      final receiptHex = info['receiptHex'] as String? ?? '';
      if (ackedId != null && receiptHex.isNotEmpty) {
        _confirmOutboxDeliveryIfValid(
          ackedPacketId: ackedId,
          recipientDestHex: sourceHex,
          receiptHex: receiptHex,
          hops: hops,
          viaLabel: transportLabel,
        );
      }
    }

    final relayHex = info['relayWireHex'] as String?;
    if (relayHex != null && relayHex.isNotEmpty) {
      unawaited(_fanOutWireHex(relayHex, sendToRelayWs: false));
    }
    return true;
  }

  @override
  void dispose() {
    _disposed = true;
    _dtnArqTimer?.cancel();
    _androidEventsSub?.cancel();
    _relayWsSub?.cancel();
    try {
      _relayWs?.close();
    } catch (_) {}
    _udpSocket?.close();
    super.dispose();
  }

  static String _bytesToHex(List<int> bytes) {
    final sb = StringBuffer();
    for (final b in bytes) {
      sb.write((b & 0xFF).toRadixString(16).padLeft(2, '0'));
    }
    return sb.toString();
  }

  static Uint8List? _hexToBytes(String hex) {
    if (hex.length.isOdd) return null;
    final out = Uint8List(hex.length ~/ 2);
    for (int i = 0; i < hex.length; i += 2) {
      final v = int.tryParse(hex.substring(i, i + 2), radix: 16);
      if (v == null) return null;
      out[i ~/ 2] = v;
    }
    return out;
  }
}
