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

/// Outcome of `MeshTransportController.handleInboundWireHex` (`N-2`).
/// Only `freshVerified` (a newly seen, cryptographically verified frame) may be treated as evidence about
/// the sending endpoint, e.g. to register a UDP peer. `duplicate` is a verified frame already seen (or this
/// node's own echo) and proves nothing about who re-sent it; `rejected` failed verification.
enum InboundWireResult { freshVerified, duplicate, rejected }

class MeshContact {
  final String alias;
  final String destHex;
  final String ed25519Hex;
  final String x25519Hex;
  final String publicSubtitle;
  final String seniorSubtitle;
  final bool verified;
  final bool isOutOfTownSms;
  final String? smsPhone;

  const MeshContact({
    required this.alias,
    required this.destHex,
    this.ed25519Hex = '',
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
      ed25519Hex: ed25519Hex,
      x25519Hex: x25519Hex,
      publicSubtitle: publicSubtitle ?? this.publicSubtitle,
      seniorSubtitle: seniorSubtitle ?? this.seniorSubtitle,
      verified: verified ?? this.verified,
      isOutOfTownSms: isOutOfTownSms,
      smsPhone: smsPhone,
    );
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'alias': alias,
        'destHex': destHex.toLowerCase(),
        'ed25519Hex': ed25519Hex.toLowerCase(),
        'x25519Hex': x25519Hex.toLowerCase(),
        'publicSubtitle': publicSubtitle,
        'seniorSubtitle': seniorSubtitle,
        'verified': verified,
        'isOutOfTownSms': isOutOfTownSms,
        if (smsPhone != null) 'smsPhone': smsPhone,
      };

  static MeshContact? fromJson(dynamic raw) {
    if (raw is! Map) return null;
    final dest = (raw['destHex'] as String? ?? '').toLowerCase();
    final ed = (raw['ed25519Hex'] as String? ?? '').toLowerCase();
    final x = (raw['x25519Hex'] as String? ?? '').toLowerCase();
    final isSms = (raw['isOutOfTownSms'] as bool?) ?? false;
    if (dest.length != 32 || x.length != 64) return null;
    if (!isSms && ed.length != 64) return null;
    return MeshContact(
      alias: (raw['alias'] as String?) ?? 'Mesh Contact',
      destHex: dest,
      ed25519Hex: ed,
      x25519Hex: x,
      publicSubtitle: (raw['publicSubtitle'] as String?) ?? 'Pinned Mesh Contact',
      seniorSubtitle:
          (raw['seniorSubtitle'] as String?) ?? 'Saved neighborhood contact',
      verified: (raw['verified'] as bool?) ?? false,
      isOutOfTownSms: isSms,
      smsPhone: raw['smsPhone'] as String?,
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
  bool relayConfirmed;

  PendingDtnOutboxItem({
    required this.packetId,
    required this.recipientDestHex,
    required this.isBroadcast,
    required this.wireHex,
    required this.createdAtS,
    required this.lastAttemptS,
    this.attempts = 0,
    this.relayConfirmed = false,
  });

  Map<String, dynamic> toJson() => <String, dynamic>{
        'packetId': packetId,
        'recipientDestHex': recipientDestHex,
        'isBroadcast': isBroadcast,
        'wireHex': wireHex,
        'createdAtS': createdAtS,
        'lastAttemptS': lastAttemptS,
        'attempts': attempts,
        'relayConfirmed': relayConfirmed,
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
        relayConfirmed: (raw['relayConfirmed'] as bool?) ?? false,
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
  int lastVerifiedAtS;

  UdpPeerEndpoint(this.address, this.port, {int? lastVerifiedAtS})
      : lastVerifiedAtS =
            lastVerifiedAtS ?? (DateTime.now().millisecondsSinceEpoch ~/ 1000);

  @override
  bool operator ==(Object other) =>
      other is UdpPeerEndpoint &&
      other.address.address == address.address &&
      other.port == port;

  @override
  int get hashCode => Object.hash(address.address, port);
}

/// Fail-closed atomic local node-seed, 24-word recovery phrase, pinned contact, and DTN outbox persistence helper (`C-4`, `M-03`, `M-05`).
class MeshLocalStore {
  static const int maxPersistedDtnFrames = 128;
  static const int maxPersistedContacts = 256;

  static CellFallMeshBridge loadOrCreateBridge({
    File? stateFile,
    String? explicitLibraryPath,
    String? keystoreSeedHex,
    String? keystorePhrase,
    bool omitPlaintextSeed = false,
    bool deferInitialSave = false,
  }) {
    String? savedSeedHex = keystoreSeedHex;
    String? savedPhrase = keystorePhrase;
    int savedAnnounceSeq = 1;
    List<PendingDtnOutboxItem> existingDtn = const <PendingDtnOutboxItem>[];
    List<MeshContact> existingContacts = const <MeshContact>[];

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
      final rawContacts = decoded['pinnedContacts'];
      if (rawContacts is List) {
        existingContacts = rawContacts
            .map(MeshContact.fromJson)
            .whereType<MeshContact>()
            .take(maxPersistedContacts)
            .toList();
      }
    }

    final bridge = CellFallMeshBridge(
      explicitLibraryPath: explicitLibraryPath,
      seedHex: savedSeedHex,
      transferPhrase: savedPhrase,
      announceSeqFloor: savedAnnounceSeq,
    );

    if (stateFile != null && savedSeedHex == null && !deferInitialSave) {
      saveState(
        stateFile: stateFile,
        seedHex: bridge.localNode.seedHex,
        transferPhrase: bridge.localNode.transferPhrase,
        announceSeq: bridge.localNode.announceSeq,
        pendingOutbox: existingDtn,
        pinnedContacts: existingContacts,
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

  /// Loads persisted pinned contacts from `stateFile`, cryptographically re-verifying every
  /// `(destHex, ed25519Hex, x25519Hex)` binding via `bridge.verifyPeerBinding` (`C-4`, `P2-28`).
  static List<MeshContact> loadPinnedContacts(
    File? stateFile,
    CellFallMeshBridge bridge,
  ) {
    if (stateFile == null || !stateFile.existsSync()) {
      return <MeshContact>[];
    }
    try {
      final decoded =
          jsonDecode(stateFile.readAsStringSync()) as Map<String, dynamic>;
      final list = decoded['pinnedContacts'];
      if (list is List) {
        return list
            .map(MeshContact.fromJson)
            .whereType<MeshContact>()
            .where((c) =>
                c.isOutOfTownSms ||
                bridge.verifyPeerBinding(
                  destHex: c.destHex,
                  ed25519Hex: c.ed25519Hex,
                  x25519Hex: c.x25519Hex,
                ))
            .take(maxPersistedContacts)
            .toList();
      }
    } catch (_) {}
    return <MeshContact>[];
  }

  /// NEW-MOB-6: Creates `.tmp` with mode `0600` BEFORE writing any seed or state bytes, and propagates
  /// filesystem errors to callers rather than silently swallowing persistence failures.
  static void saveState({
    required File stateFile,
    required String seedHex,
    required String transferPhrase,
    required int announceSeq,
    required List<PendingDtnOutboxItem> pendingOutbox,
    List<MeshContact> pinnedContacts = const <MeshContact>[],
    bool omitPlaintextSeed = false,
  }) {
    stateFile.parent.createSync(recursive: true);
    final bounded = pendingOutbox.length > maxPersistedDtnFrames
        ? pendingOutbox.sublist(pendingOutbox.length - maxPersistedDtnFrames)
        : pendingOutbox;
    final boundedContacts = pinnedContacts.length > maxPersistedContacts
        ? pinnedContacts
            .sublist(pinnedContacts.length - maxPersistedContacts)
        : pinnedContacts;
    final map = <String, dynamic>{
      'version': 4,
      'keystoreSealed': omitPlaintextSeed,
      'announceSeq': announceSeq,
      'pendingDtnEntries': bounded.map((e) => e.toJson()).toList(),
      'pendingDtnWireHex': bounded.map((e) => e.wireHex).toList(),
      'pinnedContacts': boundedContacts.map((c) => c.toJson()).toList(),
    };
    if (!omitPlaintextSeed) {
      map['seedHex'] = seedHex;
      map['transferPhrase'] = transferPhrase;
    }
    final payload = jsonEncode(map);
    final tmp = File('${stateFile.path}.tmp');
    tmp.writeAsBytesSync(const <int>[], flush: true);
    if (!Platform.isWindows) {
      final chmodRes =
          Process.runSync('chmod', <String>['600', tmp.path]);
      if (chmodRes.exitCode != 0) {
        try {
          tmp.deleteSync();
        } catch (_) {}
        throw FileSystemException(
          'Failed setting 0600 permissions on state temp file (${chmodRes.stderr})',
          tmp.path,
        );
      }
    }
    tmp.writeAsStringSync(payload, flush: true);
    tmp.renameSync(stateFile.path);
  }
}

/// Multi-transport physical mesh coordinator unifying Dual-Role Android BLE GATT,
/// Wi-Fi Direct + UDP `19150` datagram bus, and `192.168.4.1` Relay WebSocket sync.
class MeshTransportController extends ChangeNotifier {
  static const MethodChannel _methodChannel =
      MethodChannel('com.yettibear.cellfall/transport');
  static const EventChannel _eventChannel =
      EventChannel('com.yettibear.cellfall/transport_events');

  // H-7: 128-entry verified UDP peer table cap with age-based eviction.
  static const int maxUdpPeers = 128;
  static const int maxPendingDtnFrames = 128;
  static const int maxContacts = 256;
  static const int maxMessages = 200;
  static const int maxUdpFrameBytes = 1400;
  static const int maxUdpPacketsPerIpPer5s = 24;
  static const int minAutoAnnounceIntervalMs = 15000;
  static const int dtnRetryIntervalSeconds = 28;
  static const int dtnTtlSeconds = 24 * 3600;
  // L-07: Timestamped DeliveryAckReceipt is 152 bytes = 304 hex chars.
  static const int deliveryAckReceiptHexLen = 304;
  // C-5: Physical links count toward live SOS confirmation only while a verified frame arrived within 300s.
  static const int verifiedLinkFreshnessSeconds = 300;
  // NEW-MOB-2: Per-IP and global rate limits on Wi-Fi Direct candidate Announce probes.
  static const int wifiP2pProbeWindowMs = 10000;
  static const int wifiP2pProbeMaxGlobalPerWindow = 4;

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
  bool relayRfLinkAttached = false;
  bool relayWormholeConnected = false;
  bool relayServerDemo = false;
  bool relaySmsProviderReady = false;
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
  final List<UdpPeerEndpoint> _udpPeers = <UdpPeerEndpoint>[];
  final Map<String, List<int>> _udpIpRateBuckets = <String, List<int>>{};
  final Map<String, int> _verifiedBlePeersLastRxS = <String, int>{};
  int _lastVerifiedBleAnonRxS = 0;
  int _lastVerifiedRelayRxAtS = 0;
  final Map<String, int> _wifiP2pProbeLastMs = <String, int>{};
  final List<int> _wifiP2pProbeGlobalTimesMs = <int>[];
  WebSocket? _relayWs;
  StreamSubscription<dynamic>? _relayWsSub;
  // H-8: gateway `welcome` nonce of the CURRENT relay connection (cleared on every disconnect), and whether a
  // signed `register_portal_client` has been sent on it. No `tx_*` relay message is sent before registration.
  String? _relayAuthNonceHex;
  bool _relayRegistered = false;
  Timer? _relayRegisterDeadlineTimer;
  static final RegExp _wsAuthNonceHexPattern = RegExp(r'^[0-9a-f]{32}$');
  static final RegExp _wsAllZeroHexPattern = RegExp(r'^0+$');

  // C-5 Defect A: Live SOS status banner & bounded in-flight relay SOS tracking (`<= 64` entries).
  String? latestSosStatusBanner;
  int latestSosStatusSeq = 0;
  final Map<int, String> _inFlightRelaySosHeadlines = <int, String>{};
  final Map<int, String> _inFlightRelaySosWireHex = <int, String>{};

  Timer? _dtnArqTimer;
  int _lastCustodySyncS = 0;
  int _lastAutoAnnounceMs = 0;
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
    if (!demoMode) {
      contacts.addAll(MeshLocalStore.loadPinnedContacts(persistenceFile, bridge));
    }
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
      // C-4: Even `[DEMO]` contacts use real cryptographically bound `(destHex, ed25519Hex, x25519Hex)` keypairs!
      final mayaDemo = CellFallMeshBridge(
        seedHex: '44' * 32,
      );
      final danDemo = CellFallMeshBridge(
        seedHex: '55' * 32,
      );
      final mayaNode = mayaDemo.localNode;
      final danNode = danDemo.localNode;
      mayaDemo.dispose();
      danDemo.dispose();

      contacts.addAll(<MeshContact>[
        MeshContact(
          alias: '[DEMO] Maya Lin (Family — Verified)',
          destHex: mayaNode.destinationId,
          ed25519Hex: mayaNode.ed25519PubHex,
          x25519Hex: mayaNode.x25519PubHex,
          publicSubtitle: '3 hops • +4 dB SNR • Verified Phone Cert',
          seniorSubtitle: 'Connected via neighborhood radio',
          verified: true,
        ),
        const MeshContact(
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
          destHex: danNode.destinationId,
          ed25519Hex: danNode.ed25519PubHex,
          x25519Hex: danNode.x25519PubHex,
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
    try {
      MeshLocalStore.saveState(
        stateFile: file,
        seedHex: bridge.localNode.seedHex,
        transferPhrase: bridge.localNode.transferPhrase,
        announceSeq: bridge.currentAnnounceSeq(),
        pendingOutbox: _pendingOutbox,
        pinnedContacts: demoMode ? const <MeshContact>[] : contacts,
        omitPlaintextSeed: Platform.isAndroid,
      );
    } catch (e) {
      _log('[STORAGE ERROR] Failed persisting local mesh state: $e');
    }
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
  /// on Android (zero plaintext seed in `cellfall_node_state_v3.json`, `M-05`, `NEW-MOB-1`, `P2-25`) or `0600` local file on desktop.
  /// Fails closed with `CorruptNodeStateException` on ANY Keystore / vault error — NEVER silently mints a new identity!
  static Future<CellFallMeshBridge> loadOrCreateAndroidAwareBridge({
    File? stateFile,
    MethodChannel? channelOverride,
    bool? isAndroidOverride,
    String? explicitLibraryPath,
  }) async {
    final isAndroidPlatform = isAndroidOverride ?? Platform.isAndroid;
    final channel = channelOverride ?? _methodChannel;
    String? ksSeed;
    String? ksPhrase;
    if (isAndroidPlatform) {
      final Map<String, dynamic>? vault;
      try {
        vault = await channel.invokeMapMethod<String, dynamic>('openIdentitySeed');
      } on PlatformException catch (e) {
        throw CorruptNodeStateException(
          'AndroidKeyStore seed vault failed integrity verification (${e.code}: ${e.message})',
        );
      } catch (e) {
        throw CorruptNodeStateException(
          'AndroidKeyStore seed vault unavailable ($e)',
        );
      }
      if (vault == null) {
        throw const CorruptNodeStateException(
          'AndroidKeyStore seed vault returned null state — refusing silent identity reset',
        );
      }
      if (vault['exists'] == true) {
        final candidate = vault['seedHex'] as String?;
        if (candidate == null ||
            candidate.length != 64 ||
            !RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(candidate)) {
          throw const CorruptNodeStateException(
            'AndroidKeyStore seed vault returned invalid 32-byte seedHex — refusing silent identity reset',
          );
        }
        ksSeed = candidate;
        ksPhrase = vault['transferPhrase'] as String?;
      }
    }

    // NEW-MOB-1: On Android first boot (`ksSeed == null`), defer writing `stateFile` until `sealIdentitySeed` returns true.
    final bridge = MeshLocalStore.loadOrCreateBridge(
      stateFile: stateFile,
      explicitLibraryPath: explicitLibraryPath,
      keystoreSeedHex: ksSeed,
      keystorePhrase: ksPhrase,
      omitPlaintextSeed: isAndroidPlatform,
      deferInitialSave: isAndroidPlatform && ksSeed == null,
    );

    if (isAndroidPlatform && ksSeed == null) {
      bool? sealed;
      try {
        sealed = await channel.invokeMethod<bool>(
          'sealIdentitySeed',
          <String, dynamic>{
            'seedHex': bridge.localNode.seedHex,
            'transferPhrase': bridge.localNode.transferPhrase,
          },
        );
      } catch (_) {
        sealed = false;
      }
      if (sealed != true) {
        bridge.dispose();
        throw const CorruptNodeStateException(
          'AndroidKeyStore failed to seal newly initialized identity seed',
        );
      }
      if (stateFile != null) {
        MeshLocalStore.saveState(
          stateFile: stateFile,
          seedHex: bridge.localNode.seedHex,
          transferPhrase: bridge.localNode.transferPhrase,
          announceSeq: bridge.localNode.announceSeq,
          pendingOutbox: MeshLocalStore.loadPendingDtnOutbox(stateFile),
          pinnedContacts: MeshLocalStore.loadPinnedContacts(stateFile, bridge),
          omitPlaintextSeed: true,
        );
      }
    }
    return bridge;
  }

  /// M-05 & NEW-MOB-4: Restores an identity from a 24-word recovery phrase (or 12-word transfer phrase),
  /// elevates `announceSeqFloor` strictly above any previously persisted sequence counter, and preserves C-4-verified
  /// pinned contacts and queued DTN outbox entries. On Android the restored seed is sealed in the AndroidKeyStore vault
  /// (`sealIdentitySeed`) BEFORE any state is written; if sealing fails or errors, nothing is saved, the restored
  /// bridge is disposed, and `CorruptNodeStateException` is thrown (fail closed).
  static Future<CellFallMeshBridge> restoreFromPhraseAndroidAware({
    required String phrase,
    File? stateFile,
    MethodChannel? channelOverride,
    bool? isAndroidOverride,
    String? explicitLibraryPath,
    int? announceSeqFloorOverride,
  }) async {
    final isAndroidPlatform = isAndroidOverride ?? Platform.isAndroid;
    final channel = channelOverride ?? _methodChannel;
    int prevAnnounceSeq = 0;
    if (stateFile != null && stateFile.existsSync()) {
      try {
        final parsed = jsonDecode(stateFile.readAsStringSync());
        if (parsed is Map) {
          prevAnnounceSeq = (parsed['announceSeq'] as num?)?.toInt() ?? 0;
        }
      } catch (_) {}
    }
    final seqFloor = announceSeqFloorOverride ??
        (prevAnnounceSeq >= 1 ? prevAnnounceSeq + 1 : 1);

    final restored = CellFallMeshBridge(
      explicitLibraryPath: explicitLibraryPath,
      transferPhrase: phrase,
      restoreFromPhraseOnly: true,
      announceSeqFloor: seqFloor,
    );
    final preservedOutbox = MeshLocalStore.loadPendingDtnOutbox(stateFile);
    final preservedPins =
        MeshLocalStore.loadPinnedContacts(stateFile, restored);

    if (isAndroidPlatform) {
      bool? sealed;
      try {
        sealed = await channel.invokeMethod<bool>(
          'sealIdentitySeed',
          <String, dynamic>{
            'seedHex': restored.localNode.seedHex,
            'transferPhrase': restored.localNode.transferPhrase,
          },
        );
      } catch (_) {
        sealed = false;
      }
      if (sealed != true) {
        restored.dispose();
        throw const CorruptNodeStateException(
          'AndroidKeyStore failed to seal the restored identity seed — nothing was saved',
        );
      }
    }
    if (stateFile != null) {
      MeshLocalStore.saveState(
        stateFile: stateFile,
        seedHex: restored.localNode.seedHex,
        transferPhrase: restored.localNode.transferPhrase,
        announceSeq: restored.currentAnnounceSeq(),
        pendingOutbox: preservedOutbox,
        pinnedContacts: preservedPins,
        omitPlaintextSeed: isAndroidPlatform,
      );
    }
    return restored;
  }

  bool _isUdpPeerFreshVerified(UdpPeerEndpoint ep, int nowS) =>
      ep.lastVerifiedAtS > 0 &&
      (nowS - ep.lastVerifiedAtS) <= verifiedLinkFreshnessSeconds;

  bool _hasFreshVerifiedBleLink(int nowS) {
    if (!bleRunning) return false;
    final hasFreshAddr = _verifiedBlePeersLastRxS.values
        .any((t) => t > 0 && (nowS - t) <= verifiedLinkFreshnessSeconds);
    final hasFreshAnon = _lastVerifiedBleAnonRxS > 0 &&
        (nowS - _lastVerifiedBleAnonRxS) <= verifiedLinkFreshnessSeconds;
    return hasFreshAddr || hasFreshAnon;
  }

  bool _hasFreshVerifiedRelayLink(int nowS) {
    return relayConnected &&
        _relayRegistered &&
        !relayServerDemo &&
        (relayRfLinkAttached || relayWormholeConnected) &&
        _lastVerifiedRelayRxAtS > 0 &&
        (nowS - _lastVerifiedRelayRxAtS) <= verifiedLinkFreshnessSeconds;
  }

  @visibleForTesting
  int get authenticatedUdpPeerCount {
    final nowS = _unixNowS();
    return _udpPeers.where((p) => _isUdpPeerFreshVerified(p, nowS)).length;
  }

  @visibleForTesting
  int get totalUdpEndpointCount => _udpPeers.length;

  @visibleForTesting
  void injectRelayWsJsonForTest(String rawJson) => _handleRelayWsMessage(rawJson);

  void _recordUdpPeerEndpoint(
    InternetAddress address,
    int port, {
    required int verifiedAtS,
  }) {
    final idx = _udpPeers.indexWhere(
      (p) => p.address.address == address.address && p.port == port,
    );
    if (idx >= 0) {
      if (verifiedAtS > _udpPeers[idx].lastVerifiedAtS) {
        _udpPeers[idx].lastVerifiedAtS = verifiedAtS;
      }
      return;
    }
    if (_udpPeers.length >= maxUdpPeers) {
      // H-7 & NEW-MOB-5: Evict unverified candidates (`lastVerifiedAtS == 0`) first, then oldest verified endpoint.
      int oldestIdx = 0;
      for (int i = 1; i < _udpPeers.length; i++) {
        if (_udpPeers[i].lastVerifiedAtS < _udpPeers[oldestIdx].lastVerifiedAtS) {
          oldestIdx = i;
        }
      }
      _udpPeers.removeAt(oldestIdx);
    }
    _udpPeers.add(UdpPeerEndpoint(address, port, lastVerifiedAtS: verifiedAtS));
  }

  void _recordAuthenticatedUdpPeer(InternetAddress address, int port) {
    _recordUdpPeerEndpoint(address, port, verifiedAtS: _unixNowS());
  }

  /// L-24, H-7 & NEW-MOB-2: Rate-limited one-shot signed `Announce` probe to a newly discovered Wi-Fi Direct IP
  /// (only while a Wi-Fi Direct group is formed, capped per-source and globally) WITHOUT inserting that IP
  /// into verified `_udpPeers` until the peer replies with a cryptographically verified frame!
  void _probeUnverifiedWifiP2pCandidate(InternetAddress ip) {
    final sock = _udpSocket;
    if (sock == null || !wifiDirectGroupFormed) return;
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    final key = ip.address;
    final lastIpMs = _wifiP2pProbeLastMs[key];
    if (lastIpMs != null && (nowMs - lastIpMs) < wifiP2pProbeWindowMs) {
      return;
    }
    _wifiP2pProbeGlobalTimesMs
        .removeWhere((t) => (nowMs - t) >= wifiP2pProbeWindowMs);
    if (_wifiP2pProbeGlobalTimesMs.length >= wifiP2pProbeMaxGlobalPerWindow) {
      return;
    }
    _wifiP2pProbeLastMs[key] = nowMs;
    if (_wifiP2pProbeLastMs.length > 64) {
      _wifiP2pProbeLastMs.remove(_wifiP2pProbeLastMs.keys.first);
    }
    _wifiP2pProbeGlobalTimesMs.add(nowMs);

    final wireHex = bridge.buildAnnounceHex(alias: localAlias);
    final raw = _hexToBytes(wireHex);
    if (raw == null || raw.isEmpty || raw.length > maxUdpFrameBytes) return;
    final targetPort =
        udpBoundPort > 0 ? udpBoundPort : bridge.localNode.wifiP2pPort;
    try {
      sock.send(raw, ip, targetPort);
    } catch (_) {}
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

  /// C-5: Counts ONLY physical radio links on which a cryptographically verified frame arrived within the last
  /// `verifiedLinkFreshnessSeconds` (`300 s`), excluding demo relays, bare Wi-Fi Direct groups, and unverified BLE centrals!
  int get activePhysicalLinkCount {
    final nowS = _unixNowS();
    int count = 0;
    if (_hasFreshVerifiedBleLink(nowS)) count += 1;
    if (udpRunning && _udpPeers.any((p) => _isUdpPeerFreshVerified(p, nowS))) {
      count += 1;
    }
    if (_hasFreshVerifiedRelayLink(nowS)) {
      count += 1;
    }
    return count;
  }

  String buildStatusSummary({required bool seniorMode}) {
    if (seniorMode) {
      if (activePhysicalLinkCount > 0) {
        return '✓ Connected to Neighborhood Radio — Working while cell towers are down';
      }
      return 'Off-Grid Standby — Saving messages safely until a nearby radio connects';
    }
    final parts = <String>[
      if (relayConnected)
        'Relay Connected ($activeRepeaters Repeaters • ${relayBatteryVolts == "--" ? "No RF Vbat" : "${relayBatteryVolts}V"})'
      else if (bleRunning || udpRunning)
        'BLE Peers: $blePeersConnected • UDP Peers: ${_udpPeers.length}'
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
    _verifiedBlePeersLastRxS.clear();
    _lastVerifiedBleAnonRxS = 0;
    wifiDirectRunning = false;
    wifiDirectGroupFormed = false;
    _wifiP2pProbeLastMs.clear();
    _wifiP2pProbeGlobalTimesMs.clear();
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
        if (!bleRunning || blePeersConnected <= 0) {
          _verifiedBlePeersLastRxS.clear();
          _lastVerifiedBleAnonRxS = 0;
        }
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
        unawaited(broadcastSignedAnnounce(automatic: true));
        unawaited(_pullCustodySyncIfDue());
        unawaited(_flushPendingDtnOutbox(forceImmediate: true));
        break;
      case 'ble_peer_disconnected':
        final disconnectedAddr = event['address'] as String?;
        if (disconnectedAddr != null && disconnectedAddr.isNotEmpty) {
          _verifiedBlePeersLastRxS.remove(disconnectedAddr);
        }
        blePeersConnected = (event['peers'] as num?)?.toInt() ?? 0;
        if (blePeersConnected <= 0) {
          _verifiedBlePeersLastRxS.clear();
          _lastVerifiedBleAnonRxS = 0;
        }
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
        final isGo = (event['isGroupOwner'] as bool?) ?? false;
        wifiDirectGroupOwnerIp = event['groupOwnerIp'] as String?;
        // L-24 & H-7: Probe the GO IP (when we are client) with a signed Announce; peer enters `_udpPeers`
        // strictly after replying with a cryptographically verified Wire v2 frame!
        if (!isGo && wifiDirectGroupOwnerIp != null) {
          final ip = InternetAddress.tryParse(wifiDirectGroupOwnerIp!);
          if (ip != null) {
            _probeUnverifiedWifiP2pCandidate(ip);
          }
        }
        _log('[WIFI-P2P] Group formed (role=${isGo ? "GO" : "Client"}, GO: ${wifiDirectGroupOwnerIp ?? "local"})');
        _safeNotify();
        unawaited(broadcastSignedAnnounce(automatic: true));
        unawaited(_pullCustodySyncIfDue());
        unawaited(_flushPendingDtnOutbox(forceImmediate: true));
        break;
      case 'wifi_p2p_peer_ip':
        // L-24 & NEW-MOB-2: Group Owner received subnet-validated client hello -> rate-limited signed Announce probe!
        final peerIpStr = event['peerIp'] as String?;
        if (peerIpStr != null) {
          final ip = InternetAddress.tryParse(peerIpStr);
          if (ip != null) {
            _log('[WIFI-P2P] Discovered Wi-Fi Direct client IP $peerIpStr -> probing with signed Announce');
            _probeUnverifiedWifiP2pCandidate(ip);
          }
        }
        break;
      case 'captive_wifi_bound':
        captiveWifiBound = (event['bound'] as bool?) ?? false;
        _log('[WIFI] Captive AP ("Emergency-Text-Network") socket binding: $captiveWifiBound');
        _safeNotify();
        break;
      case 'rx_wire_frame':
        final wireHex = event['wireHex'] as String? ?? '';
        final via = event['transport'] as String? ?? 'ble';
        final peerAddr = event['peerAddress'] as String?;
        if (wireHex.isNotEmpty) {
          handleInboundWireHex(
            wireHex,
            transportLabel: via.toUpperCase(),
            blePeerAddress: via.toLowerCase() == 'ble' ? peerAddr : null,
          );
        }
        break;
    }
  }

  // ---------------------------------------------------------------------------
  // 2. Local Subnet / Wi-Fi Direct / HaLow UDP `19150` Mesh Bus (`H-7`, `P2-27`)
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
          final result = handleInboundWireHex(
            _bytesToHex(dg.data),
            transportLabel: 'UDP:${dg.port}',
          );
          // H-7, N-2 & P2-27: Record the UDP peer endpoint only for a FRESH, cryptographically verified frame;
          // a re-sent duplicate says nothing about the endpoint that re-sent it.
          if (result == InboundWireResult.freshVerified) {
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

  /// NEW-MOB-5 & C-5: Inserts an explicit UDP candidate through the 128-entry `_recordUdpPeerEndpoint` cap
  /// with `verifiedAtS: 0` so outbound `Announce` discovery probes reach it, while refusing to count it as a
  /// live verified link until a fresh cryptographically verified frame arrives from that endpoint!
  void addExplicitUdpPeer(InternetAddress address, int port) {
    _recordUdpPeerEndpoint(address, port, verifiedAtS: 0);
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

  /// Transmits `raw` to known `_udpPeers` (and optionally emits a subnet discovery broadcast).
  /// C-5: Returns ONLY the count of fresh verified `_udpPeers` (`lastVerifiedAtS` within `300 s`) reached —
  /// NEVER counting unverified `addExplicitUdpPeer` candidates or blind `255.255.255.255` broadcasts!
  int _transmitUdpBytes(Uint8List raw, {bool includeBroadcast = true}) {
    final sock = _udpSocket;
    if (sock == null || raw.length > maxUdpFrameBytes) return 0;
    final nowS = _unixNowS();
    int verifiedPeersReached = 0;
    for (final ep in _udpPeers) {
      try {
        if (sock.send(raw, ep.address, ep.port) > 0 &&
            _isUdpPeerFreshVerified(ep, nowS)) {
          verifiedPeersReached += 1;
        }
      } catch (_) {}
    }
    if (includeBroadcast && sock.broadcastEnabled) {
      try {
        final bcastPort =
            udpBoundPort > 0 ? udpBoundPort : bridge.localNode.wifiP2pPort;
        sock.send(raw, InternetAddress('255.255.255.255'), bcastPort);
      } catch (_) {}
    }
    return verifiedPeersReached;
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
      _clearRelaySessionAuth();
      relayConnected = true;
      _log('[RELAY] Connected to $relayWsUrl -> awaiting gateway welcome (H-8)');
      _safeNotify();

      // H-8 & B-CLI-2: The gateway speaks first with a per-connection `welcome` nonce within 10 s. Registration
      // (signed over that nonce) and the DTN outbox flush both happen in `_handleRelayWelcome`, never before it.
      _relayRegisterDeadlineTimer?.cancel();
      _relayRegisterDeadlineTimer = Timer(const Duration(seconds: 10), () {
        if (!_disposed && relayConnected && !_relayRegistered) {
          _log('[SECURITY] Relay welcome/registration 10s deadline expired — closing unauthenticated socket');
          unawaited(disconnectRelayWebSocket());
        }
      });
      _relayWsSub = ws.listen(
        _handleRelayWsMessage,
        onDone: () {
          relayConnected = false;
          relayRfLinkAttached = false;
          relayWormholeConnected = false;
          relayServerDemo = false;
          _relayWs = null;
          _clearRelaySessionAuth();
          _log('[RELAY] Disconnected from $relayWsUrl');
          _safeNotify();
        },
        onError: (_) {
          relayConnected = false;
          relayRfLinkAttached = false;
          relayWormholeConnected = false;
          relayServerDemo = false;
          _relayWs = null;
          _clearRelaySessionAuth();
          _safeNotify();
        },
      );
      return true;
    } catch (e) {
      relayConnected = false;
      _log('[RELAY] Offline ($relayWsUrl unreachable — retaining in local DTN)');
      _safeNotify();
      return false;
    }
  }

  Future<void> disconnectRelayWebSocket() async {
    _relayRegisterDeadlineTimer?.cancel();
    _relayRegisterDeadlineTimer = null;
    await _relayWsSub?.cancel();
    _relayWsSub = null;
    try {
      await _relayWs?.close();
    } catch (_) {}
    _relayWs = null;
    _clearRelaySessionAuth();
    relayConnected = false;
    relayRfLinkAttached = false;
    relayWormholeConnected = false;
    relayServerDemo = false;
    _safeNotify();
  }

  /// H-8: Forgets the per-connection gateway nonce and registration state; every new connection must
  /// receive its own `welcome` before this client registers or sends any relay traffic.
  void _clearRelaySessionAuth() {
    _relayRegisterDeadlineTimer?.cancel();
    _relayRegisterDeadlineTimer = null;
    _relayAuthNonceHex = null;
    _relayRegistered = false;
    _lastVerifiedRelayRxAtS = 0;
  }

  /// H-8: Accepts the first well-formed `welcome` on the current connection (32 lowercase hex nonce, not all
  /// zero, and the expected `regDomain`), keeps its nonce for the life of the connection, and registers. A
  /// malformed or repeated welcome is ignored and sends nothing.
  void _handleRelayWelcome(Map<String, dynamic> msg) {
    if (_relayWs == null) return;
    final nonceHex = msg['authNonceHex'];
    if (nonceHex is! String ||
        !_wsAuthNonceHexPattern.hasMatch(nonceHex) ||
        _wsAllZeroHexPattern.hasMatch(nonceHex) ||
        msg['regDomain'] != kWsRegistrationDomain) {
      _log('[SECURITY] Ignored malformed relay welcome (H-8): no registration sent');
      return;
    }
    if (_relayAuthNonceHex != null) {
      _log('[SECURITY] Ignored repeated relay welcome on the same connection (H-8)');
      return;
    }
    _relayAuthNonceHex = nonceHex;
    if (_sendSignedRelayRegistration()) {
      _relayRegisterDeadlineTimer?.cancel();
      _relayRegisterDeadlineTimer = null;
      _log('[RELAY] Registered with gateway (signed connection nonce, H-8) -> syncing mesh state');
      unawaited(_flushPendingDtnOutbox(forceImmediate: true));
    }
    _safeNotify();
  }

  /// H-8: Sends `register_portal_client` with `authSigHex` = Ed25519 over
  /// `"cellfall.ws.reg.v1" || nonce_16b || dest_16b` for the current connection's welcome nonce and the current
  /// identity. Never sends an unsigned registration: returns false and sends nothing when there is no socket,
  /// no welcome nonce yet, or the native signer refuses the nonce.
  bool _sendSignedRelayRegistration() {
    final ws = _relayWs;
    final nonceHex = _relayAuthNonceHex;
    if (ws == null || nonceHex == null) return false;
    final sigHex = bridge.signWsRegistrationHex(authNonceHex: nonceHex);
    if (sigHex == null) {
      _log('[SECURITY] Native signer refused the relay welcome nonce (H-8): no registration sent');
      return false;
    }
    try {
      ws.add(jsonEncode(<String, dynamic>{
        'type': 'register_portal_client',
        'destHex': bridge.localNode.destinationId,
        'ed25519Hex': bridge.localNode.ed25519PubHex,
        'x25519Hex': bridge.localNode.x25519PubHex,
        'authSigHex': sigHex,
      }));
    } catch (_) {
      return false;
    }
    _relayRegistered = true;
    return true;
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
      case 'welcome':
        _handleRelayWelcome(msg);
        break;

      case 'mesh_state':
        final serverDemo = (msg['demoMode'] as bool?) ?? false;
        relayServerDemo = serverDemo;
        channelUtilPct =
            (msg['channelUtilPct'] as num?)?.toInt() ?? channelUtilPct;
        final batt = msg['batteryVolts'];
        relayBatteryVolts = (batt is String && batt.isNotEmpty) ? batt : '--';
        activeRepeaters =
            (msg['activeRepeaters'] as num?)?.toInt() ?? activeRepeaters;
        relayWormholeConnected =
            (msg['wormholeConnected'] as bool?) ?? relayWormholeConnected;
        relaySmsProviderReady =
            (msg['smsProviderReady'] as bool?) ?? relaySmsProviderReady;
        // C-5: Never synthesize `relayRfLinkAttached` from `activeRepeaters > 0`!
        relayRfLinkAttached = (msg['rfLinkAttached'] as bool?) ?? false;

        // P2-22: Pin gateway Ed25519 bulletin signer on first non-demo use; never let demoMode overwrite it!
        final gwEd = (msg['gatewayEd25519Hex'] as String? ?? '').toLowerCase();
        if (gwEd.length == 64) {
          if (serverDemo) {
            _ephemeralDemoGatewayEd25519Hex = gwEd;
          } else {
            _pinnedGatewayEd25519Hex ??= gwEd;
          }
        }

        bool sawVerifiedRelayProof = false;
        final peersList = msg['peers'] as List<dynamic>? ?? const <dynamic>[];
        for (final item in peersList.whereType<Map>()) {
          final destHex = (item['destHex'] as String? ?? '').toLowerCase();
          final edHex = (item['ed25519Hex'] as String? ?? '').toLowerCase();
          final xHex = (item['x25519Hex'] as String? ?? '').toLowerCase();
          final alias = item['alias'] as String? ?? 'Mesh Node';
          final hops = (item['hops'] as num?)?.toInt() ?? 1;
          final snr = (item['snrDb'] as num?)?.toInt() ?? 0;
          if (destHex.length == 32 && xHex.length == 64) {
            // C-4 & P2-10: If contact is already pinned, protect its immutable keys; if brand-new first contact,
            // strictly require `ed25519Hex` AND cryptographic `DestinationId` binding verification!
            final existingIdx = contacts
                .indexWhere((c) => c.destHex.toLowerCase() == destHex);
            if (existingIdx >= 0) {
              if (_upsertDiscoveredContact(
                MeshContact(
                  alias: alias,
                  destHex: destHex,
                  ed25519Hex: edHex.isEmpty
                      ? contacts[existingIdx].ed25519Hex
                      : edHex,
                  x25519Hex: xHex,
                  publicSubtitle:
                      '$hops hop${hops == 1 ? "" : "s"} • ${snr >= 0 ? "+$snr" : "$snr"} dB SNR • Discovered via Relay',
                  seniorSubtitle: 'Connected via neighborhood radio',
                  verified: false,
                ),
              )) {
                sawVerifiedRelayProof = true;
              }
            } else if (edHex.length == 64) {
              if (_upsertDiscoveredContact(
                MeshContact(
                  alias: alias,
                  destHex: destHex,
                  ed25519Hex: edHex,
                  x25519Hex: xHex,
                  publicSubtitle:
                      '$hops hop${hops == 1 ? "" : "s"} • ${snr >= 0 ? "+$snr" : "$snr"} dB SNR • Discovered via Relay',
                  seniorSubtitle: 'Connected via neighborhood radio',
                  verified: false,
                ),
              )) {
                sawVerifiedRelayProof = true;
              }
            } else {
              _log(
                '[SECURITY] Rejected relay peer $destHex missing Ed25519 key binding (C-4)',
              );
            }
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
            if (verifiedText != null && verifiedText.isNotEmpty) {
              sawVerifiedRelayProof = true;
              if (!messages.contains(verifiedText)) {
                _pushMessage(verifiedText, atTop: false);
              }
            }
          }
        }
        if (!serverDemo && sawVerifiedRelayProof) {
          _lastVerifiedRelayRxAtS = _unixNowS();
        }
        _safeNotify();
        break;

      case 'rx_wire_frame':
        final wireHex = msg['wireHex'] as String? ?? '';
        final senderAlias = msg['senderAlias'] as String?;
        final senderDest = (msg['senderDestHex'] as String?)?.toLowerCase();
        final senderEd = (msg['senderEd25519Hex'] as String? ?? '').toLowerCase();
        final senderX = (msg['senderX25519Hex'] as String? ?? '').toLowerCase();
        if (wireHex.length < 96) break;
        final headerSourceHex = wireHex.substring(64, 96).toLowerCase();
        // H-10: Reject any relay frame whose JSON `senderDestHex` disagrees with the immutable Wire v2 header `source`!
        if (senderDest != null &&
            senderDest.isNotEmpty &&
            senderDest != headerSourceHex) {
          _log(
            '[SECURITY] Rejected inbound relay DM with mismatched header source ($headerSourceHex != $senderDest)',
          );
          break;
        }
        String? candidateEd;
        String? candidateX;
        final idx = contacts
            .indexWhere((c) => c.destHex.toLowerCase() == headerSourceHex);
        if (idx >= 0) {
          candidateEd = contacts[idx].ed25519Hex;
          candidateX = contacts[idx].x25519Hex;
        } else if (senderEd.length == 64 &&
            senderX.length == 64 &&
            bridge.verifyPeerBinding(
              destHex: headerSourceHex,
              ed25519Hex: senderEd,
              x25519Hex: senderX,
            )) {
          candidateEd = senderEd;
          candidateX = senderX;
        } else {
          _log(
            '[SECURITY] Rejected first-contact relay DM from $headerSourceHex failing C-4 DestinationId binding',
          );
          break;
        }
        final rxRes = handleInboundWireHex(
          wireHex,
          explicitSenderEd25519Hex: candidateEd,
          explicitSenderX25519Hex: candidateX,
          explicitSenderAlias: senderAlias,
          transportLabel: 'LORA-RELAY',
        );
        if (!relayServerDemo && rxRes == InboundWireResult.freshVerified) {
          _lastVerifiedRelayRxAtS = _unixNowS();
        }
        break;

      case 'relay_unavailable':
        final reason = msg['reason'] as String? ?? 'NO RF LINK ATTACHED';
        final isBcast = msg['isBroadcast'] == true;
        int? pktId = (msg['packetId'] as num?)?.toInt();
        if (pktId == null && isBcast && _inFlightRelaySosHeadlines.isNotEmpty) {
          pktId = _inFlightRelaySosHeadlines.keys.last;
        }
        relayRfLinkAttached = false;
        if (pktId != null) {
          final existingIdx = _pendingOutbox.indexWhere(
            (e) => e.isBroadcast && e.packetId == pktId,
          );
          if (existingIdx >= 0) {
            _pendingOutbox[existingIdx].relayConfirmed = false;
            _pendingOutbox[existingIdx].lastAttemptS = 0;
            _persistLocalState();
          } else {
            final savedHex = _inFlightRelaySosWireHex[pktId];
            if (savedHex != null && savedHex.isNotEmpty) {
              _enqueueDtnOutbox(
                wireHex: savedHex,
                recipientDestHex: 'ffffffffffffffffffffffffffffffff',
                isBroadcast: true,
                attemptedNow: false,
              );
            }
          }
          final headline = _inFlightRelaySosHeadlines[pktId];
          final retryBanner = headline != null
              ? 'Not sent yet — saved, will retry: "$headline" ($reason).'
              : 'Not sent yet — saved, will retry ($reason).';
          latestSosStatusBanner = retryBanner;
          latestSosStatusSeq += 1;
          _pushMessage(retryBanner);
        } else if (isBcast) {
          final retryBanner = 'Not sent yet — saved, will retry ($reason).';
          latestSosStatusBanner = retryBanner;
          latestSosStatusSeq += 1;
          _pushMessage(retryBanner);
        }
        _log('[RELAY-UNAVAILABLE] $reason (frame retained in local DTN outbox)');
        _safeNotify();
        break;

      case 'rf_tx_queued':
        final toaMs = (msg['toaMs'] as num?)?.toInt() ?? 0;
        final isBcast = (msg['isBroadcast'] as bool?) ?? false;
        final pktId = (msg['packetId'] as num?)?.toInt();
        final rfDispatched = msg['rfDispatched'] == true;
        final wormholeForwarded = msg['wormholeForwarded'] == true;
        // C-5 Defect A: Count the gateway relay for SOS ONLY when it acknowledges RF or wormhole dispatch
        // for that exact `packetId`, while retaining the SOS entry in `_pendingOutbox` until receipt or TTL!
        if (isBcast &&
            pktId != null &&
            !relayServerDemo &&
            (rfDispatched || wormholeForwarded)) {
          final idx = _pendingOutbox.indexWhere(
            (e) => e.isBroadcast && e.packetId == pktId,
          );
          if (idx >= 0) {
            _pendingOutbox[idx].relayConfirmed = true;
            _pendingOutbox[idx].lastAttemptS = _unixNowS();
            if (_pendingOutbox[idx].attempts < 1) {
              _pendingOutbox[idx].attempts = 1;
            }
            _persistLocalState();
          }
          final headline = _inFlightRelaySosHeadlines.remove(pktId);
          _inFlightRelaySosWireHex.remove(pktId);
          if (headline != null || idx >= 0) {
            final via = rfDispatched && wormholeForwarded
                ? '915 MHz LoRa + WAN Wormhole'
                : (rfDispatched ? '915 MHz LoRa' : 'WAN Wormhole');
            final confirmed =
                '✓ Transmitted SOS: "${headline ?? "Emergency Check-In"}" via Gateway Relay ($via, ToA ${toaMs}ms; retained in DTN outbox).';
            latestSosStatusBanner = confirmed;
            latestSosStatusSeq += 1;
            _pushMessage(confirmed);
          }
        }
        _log('[RF-TX] Relay dispatched frame to 915 MHz LoRa (ToA ${toaMs}ms)');
        _safeNotify();
        break;

      case 'delivery_ack':
        // L-07, P2-09 & P2-12: Release DTN outbox entry STRICTLY when FFI cryptographically verifies the 152B (304-hex) receipt!
        final hops = (msg['hops'] as num?)?.toInt() ?? 1;
        final toaMs = (msg['toaMs'] as num?)?.toInt() ?? 0;
        final receiptHex = msg['receiptHex'] as String? ?? '';
        final rcptHex = (msg['recipientHex'] as String? ?? '').toLowerCase();
        final pktId = (msg['packetId'] as num?)?.toInt();
        if (pktId != null && receiptHex.length == deliveryAckReceiptHexLen) {
          if (_confirmOutboxDeliveryIfValid(
            ackedPacketId: pktId,
            recipientDestHex: rcptHex,
            receiptHex: receiptHex,
            hops: hops,
            viaLabel: 'RELAY (ToA ${toaMs}ms)',
          )) {
            if (!relayServerDemo) {
              _lastVerifiedRelayRxAtS = _unixNowS();
            }
          }
        }
        break;

      case 'sms_relay_result':
        // H-2 & L-24b: Report dispatch ONLY when the gateway says `accepted == true` exactly. A missing, null or
        // non-boolean `accepted` (including a bare `quotaRemaining`) is "not sent". The gateway-reported
        // remaining quota is mirrored either way.
        final accepted = msg['accepted'] == true;
        if (msg['quotaRemaining'] is num) {
          smsQuotaLeft = (msg['quotaRemaining'] as num).toInt();
        }
        final note = msg['message'] as String? ??
            (accepted
                ? 'Starlink SMS dispatched'
                : 'Starlink SMS provider unavailable — message NOT sent');
        if (!accepted) {
          _pushMessage('[Starlink SMS Not Sent]: $note');
        }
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

  /// C-4, P2-10 & P2-28: Verifies `Truncated128(BLAKE3("cellfall.dest.v1" || ed25519 || x25519)) == destHex`
  /// on EVERY contact (including first contact!), rejects any key mutation for an existing `destHex`,
  /// enforces a `<= 256` LRU cap preserving verified contacts, and persists pinned contacts to disk.
  bool _upsertDiscoveredContact(MeshContact incoming) {
    final normalizedDest = incoming.destHex.toLowerCase();
    if (normalizedDest == bridge.localNode.destinationId.toLowerCase()) {
      return false;
    }

    final existingIdx =
        contacts.indexWhere((c) => c.destHex.toLowerCase() == normalizedDest);
    if (existingIdx >= 0) {
      final current = contacts[existingIdx];
      final keyChanged = current.x25519Hex.toLowerCase() !=
              incoming.x25519Hex.toLowerCase() ||
          (current.ed25519Hex.isNotEmpty &&
              incoming.ed25519Hex.isNotEmpty &&
              current.ed25519Hex.toLowerCase() !=
                  incoming.ed25519Hex.toLowerCase());
      if (keyChanged) {
        _log(
            '[SECURITY] Blocked X25519/Ed25519 key-substitution attempt for $normalizedDest');
        return false;
      }
      final updated = current.copyWith(
        alias: current.verified ? current.alias : incoming.alias,
        publicSubtitle: incoming.publicSubtitle,
        seniorSubtitle: incoming.seniorSubtitle,
      );
      contacts.removeAt(existingIdx);
      contacts.add(updated);
      _persistLocalState();
      return true;
    }

    if (!incoming.isOutOfTownSms) {
      if (incoming.ed25519Hex.length != 64 ||
          incoming.x25519Hex.length != 64 ||
          !bridge.verifyPeerBinding(
            destHex: normalizedDest,
            ed25519Hex: incoming.ed25519Hex,
            x25519Hex: incoming.x25519Hex,
          )) {
        _log(
            '[SECURITY] Rejected first-contact peer $normalizedDest: DestinationId binding mismatch (C-4)');
        return false;
      }
    }

    if (contacts.length >= maxContacts) {
      final evictIdx =
          contacts.indexWhere((c) => !c.verified && !c.isOutOfTownSms);
      if (evictIdx < 0) {
        return false;
      }
      contacts.removeAt(evictIdx);
    }
    contacts.add(incoming);
    _persistLocalState();
    return true;
  }

  bool _confirmOutboxDeliveryIfValid({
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
    if (idx < 0) return false;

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
          '[ACK-VERIFIED/$viaLabel] Ed25519 152B DeliveryAckReceipt verified for packet #${entry.packetId} ($hops hops)');
      _safeNotify();
      return true;
    } else {
      _log(
          '[SECURITY] Rejected forged DeliveryAckReceipt for packet #${entry.packetId}');
      return false;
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

  /// H-9: Debounces automatic event-triggered announces (`>= 15s`) so rapid BLE/Wi-Fi P2P
  /// connection churn can never induce an airtime or battery announce storm.
  Future<void> broadcastSignedAnnounce({bool automatic = false}) async {
    final nowMs = DateTime.now().millisecondsSinceEpoch;
    if (automatic &&
        _lastAutoAnnounceMs > 0 &&
        nowMs - _lastAutoAnnounceMs < minAutoAnnounceIntervalMs) {
      return;
    }
    _lastAutoAnnounceMs = nowMs;
    final wireHex = bridge.buildAnnounceHex(alias: localAlias);
    if (wireHex.isEmpty) return;
    _persistLocalState();
    await _fanOutWireHex(wireHex, isAnnounce: true, sendToRelayWs: false);
  }

  void _recordInFlightRelaySos(int packetId, String headline, String wireHex) {
    if (packetId == 0) return;
    while (_inFlightRelaySosHeadlines.length >= 64 &&
        !_inFlightRelaySosHeadlines.containsKey(packetId)) {
      final oldestKey = _inFlightRelaySosHeadlines.keys.first;
      _inFlightRelaySosHeadlines.remove(oldestKey);
      _inFlightRelaySosWireHex.remove(oldestKey);
    }
    _inFlightRelaySosHeadlines[packetId] = headline;
    _inFlightRelaySosWireHex[packetId] = wireHex;
  }

  Future<String> broadcastTriage({
    required int triageCode,
    required String headline,
    int latE6 = CellFallMeshBridge.kUnknownCoordE6,
    int lonE6 = CellFallMeshBridge.kUnknownCoordE6,
  }) async {
    final wireHex = bridge.buildSosHex(
      triageCode: triageCode,
      latE6: latE6,
      lonE6: lonE6,
      note: headline,
    );

    int localRadioLinks = 0;
    bool submittedToRelay = false;
    if (wireHex.isNotEmpty) {
      final pid = CellFallMeshBridge.extractPacketIdFromWireHex(wireHex) ?? 0;
      // C-5 Defect A (1): Always enqueue the signed SOS frame to the persistent DTN outbox BEFORE any send, keyed by `packetId`!
      _enqueueDtnOutbox(
        wireHex: wireHex,
        recipientDestHex: 'ffffffffffffffffffffffffffffffff',
        isBroadcast: true,
        attemptedNow: false,
      );
      _recordInFlightRelaySos(pid, headline, wireHex);
      final nowS = _unixNowS();
      final canSubmitToRelay =
          relayConnected && _relayWs != null && _relayRegistered && _hasFreshVerifiedRelayLink(nowS);
      localRadioLinks = await _fanOutWireHex(
        wireHex,
        isSos: true,
        sendToRelayWs: canSubmitToRelay,
      );
      submittedToRelay = canSubmitToRelay && _relayWs != null;
      if (localRadioLinks > 0) {
        final idx = _pendingOutbox.indexWhere(
          (e) => e.isBroadcast && e.packetId == pid,
        );
        if (idx >= 0) {
          _pendingOutbox[idx].lastAttemptS = nowS;
          _pendingOutbox[idx].attempts = 1;
          _persistLocalState();
        }
      }
    }

    // C-5 Defect A (2): Never display `"✓ Transmitted"` until a local radio link transmitted the frame OR the
    // gateway replies `rf_tx_queued` (`rfDispatched || wormholeForwarded`) with a matching `packetId`!
    final String summary;
    if (localRadioLinks > 0) {
      summary =
          '✓ Transmitted SOS: "$headline" across $localRadioLinks live radio link(s) (retained in DTN outbox; awaiting relay/neighbor receipt).';
      _log(
        '[TX P0_SOS] Dispatched ${wireHex.length ~/ 2}B signed Triage frame across $localRadioLinks live radio link(s) (retained in DTN outbox)',
      );
    } else if (submittedToRelay) {
      summary =
          'Sending SOS: "$headline" to Gateway Relay (saved in local DTN outbox; awaiting RF/wormhole confirmation)…';
      _log(
        '[TX P0_SOS PENDING] Submitted ${wireHex.length ~/ 2}B signed Triage frame to Gateway Relay (retained in DTN outbox awaiting rf_tx_queued)',
      );
    } else {
      summary =
          'Queued SOS: "$headline" in local DTN outbox (will transmit on next radio link).';
      _log(
        '[DTN QUEUED P0_SOS] Stored ${wireHex.length ~/ 2}B signed Triage frame for next radio contact',
      );
    }
    latestSosStatusBanner = summary;
    latestSosStatusSeq += 1;
    _pushMessage(summary);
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

    // M-05: The pinned record for a destination is authoritative. Out-of-town SMS contacts are pinned without
    // the C-4 DestinationId binding check (`loadPinnedContacts`), so a destination pinned as SMS-only is
    // reachable through the gateway SMS relay only and its keys are never used to seal a mesh DM.
    final pinnedIdx = contacts
        .indexWhere((c) => c.destHex.toLowerCase() == peer.destHex.toLowerCase());
    final smsTarget = peer.isOutOfTownSms
        ? peer
        : (pinnedIdx >= 0 && contacts[pinnedIdx].isOutOfTownSms
            ? contacts[pinnedIdx]
            : null);

    if (smsTarget != null) {
      final phone = smsTarget.smsPhone?.trim() ?? '';
      if (phone.isEmpty) {
        final noPhone =
            'To ${smsTarget.alias}: Cannot send SMS — no recipient phone number configured.';
        _pushMessage(noPhone);
        _safeNotify();
        return noPhone;
      }
      if (smsQuotaLeft <= 0) return null;
      // H-8: The gateway closes a connection that sends `tx_sms_relay` before a signed registration.
      final relayWs = _relayWs;
      if (!relayConnected || relayWs == null || !_relayRegistered) {
        final offlineNotice =
            'To ${smsTarget.alias}: "$text" — Cannot send Starlink SMS while disconnected from a Gateway Relay.';
        _pushMessage(offlineNotice);
        _log('[TX SMS] Offline — connect to a Starlink Gateway Relay to send carrier SMS');
        _safeNotify();
        return offlineNotice;
      }

      final signedJson = bridge.buildSignedSmsRelayJson(
        toPhone: phone,
        body: text,
      );
      relayWs.add(signedJson);
      final summary =
          'To ${smsTarget.alias}: "$text" — Submitted Ed25519 + 18-bit PoW Starlink SMS request to Gateway (awaiting provider HTTP 2xx).';
      _pushMessage(summary);
      _log('[TX SMS] Sent Ed25519 + PoW tx_sms_relay -> ${smsTarget.alias}');
      _safeNotify();
      return summary;
    }

    // C-4: Refuse to seal an E2EE message to any peer failing DestinationId public-key binding!
    if (peer.ed25519Hex.length != 64 ||
        !bridge.verifyPeerBinding(
          destHex: peer.destHex,
          ed25519Hex: peer.ed25519Hex,
          x25519Hex: peer.x25519Hex,
        )) {
      final rejected =
          'To ${peer.alias}: Blocked — peer encryption keys failed DestinationId verification (C-4).';
      _pushMessage(rejected);
      _log('[SECURITY] Blocked outbound DM to ${peer.destHex}: failed C-4 DestinationId binding');
      _safeNotify();
      return rejected;
    }

    // H-10 & H-1: Seal every DM with KCI-resistant inner-Ed25519 signature (`sealSignedDirectMessage`),
    // splitting UTF-8 at `<= 52` bytes per frame so every frame fits the `<= 220 B` LoRa MTU!
    final chunks = CellFallMeshBridge.splitUtf8ByByteCap(text);
    int linksUsed = 0;
    int totalWireBytes = 0;
    for (int i = 0; i < chunks.length; i++) {
      final chunkText = chunks.length > 1
          ? '[${i + 1}/${chunks.length}] ${chunks[i]}'
          : chunks[i];
      final subChunks =
          CellFallMeshBridge.splitUtf8ByByteCap(chunkText);
      for (final part in subChunks) {
        final wireHex = bridge.sealSignedDirectMessage(
          recipientDestHex: peer.destHex,
          recipientX25519Hex: peer.x25519Hex,
          plaintext: part,
          qosLevel: peer.verified ? 1 : 2,
        );
        totalWireBytes += wireHex.length ~/ 2;
        final partLinks = await _fanOutWireHex(wireHex);
        if (partLinks > linksUsed) {
          linksUsed = partLinks;
        }
        if (wireHex.isNotEmpty) {
          _enqueueDtnOutbox(
            wireHex: wireHex,
            recipientDestHex: peer.destHex,
            isBroadcast: false,
            attemptedNow: partLinks > 0,
          );
        }
      }
    }

    final String summary;
    if (linksUsed > 0) {
      summary = seniorMode
          ? 'To ${peer.alias}: "$text" — ✓ Sent to neighborhood radio (held safely until delivery is confirmed).'
          : 'To ${peer.alias}: "$text" — ✓ Dispatched (${totalWireBytes}B Wire v2 KCI-Signed AEAD across $linksUsed link(s); awaiting signed ACK).';
      _log(
          '[TX -> ${peer.alias}] Dispatched ${totalWireBytes}B KCI-signed DM across $linksUsed link(s) (retained in ARQ outbox)');
    } else {
      summary = seniorMode
          ? 'To ${peer.alias}: "$text" — Saved safely on your phone (will send automatically when a radio connects).'
          : 'To ${peer.alias}: "$text" — Queued in local DTN outbox (${totalWireBytes}B Wire v2 KCI-Signed AEAD).';
      _log('[DTN QUEUED -> ${peer.alias}] Stored ${totalWireBytes}B KCI-signed DM in persistent outbox');
    }
    _pushMessage(summary);
    _safeNotify();
    return summary;
  }

  Future<int> _fanOutWireHex(
    String wireHex, {
    bool isSos = false,
    bool isAnnounce = false,
    bool sendToRelayWs = true,
  }) async {
    if (wireHex.isEmpty) return 0;
    final nowS = _unixNowS();
    int links = 0;

    if (bleRunning &&
        (isAnnounce || blePeersConnected > 0 || _hasFreshVerifiedBleLink(nowS))) {
      try {
        final bleCount = await _methodChannel.invokeMethod<int>(
              'txBleFrame',
              <String, dynamic>{
                'wireHex': wireHex,
                'requireVerifiedPeers': !isAnnounce,
              },
            ) ??
            0;
        if (bleCount > 0 && (isAnnounce || _hasFreshVerifiedBleLink(nowS))) {
          links += 1;
        }
      } catch (_) {}
    }

    if (udpRunning) {
      final raw = _hexToBytes(wireHex);
      if (raw != null &&
          _transmitUdpBytes(raw, includeBroadcast: isAnnounce || isSos) > 0) {
        links += 1;
      }
    }

    // H-8 & C-5 Defect A: Relay traffic waits for this connection's signed registration. For SOS broadcasts,
    // submitting `tx_sos_frame` over WebSocket NEVER counts as a confirmed link until the gateway replies
    // `rf_tx_queued` (`rfDispatched || wormholeForwarded`) with a matching `packetId`!
    if (sendToRelayWs && relayConnected && _relayWs != null && _relayRegistered) {
      final relayVerifiedLive = _hasFreshVerifiedRelayLink(nowS);
      if (!isSos || relayVerifiedLive) {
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
              'senderEd25519Hex': bridge.localNode.ed25519PubHex,
              'senderX25519Hex': bridge.localNode.x25519PubHex,
            }));
            if (relayVerifiedLive) {
              links += 1;
            }
          }
        } catch (_) {}
      }
    }

    return links;
  }

  /// P2-09 & C-5 Defect A (4): Retries due unacknowledged outbox frames while removing entries ONLY on a verified
  /// `DeliveryAckReceipt` (`_confirmOutboxDeliveryIfValid`) or TTL expiry (`dtnTtlSeconds`).
  Future<void> _flushPendingDtnOutbox({bool forceImmediate = false}) async {
    if (_pendingOutbox.isEmpty) return;
    final nowS = _unixNowS();
    _pendingOutbox.removeWhere((e) => nowS - e.createdAtS > dtnTtlSeconds);

    int retried = 0;
    final relayReadyForUnicast =
        relayConnected && _relayWs != null && _relayRegistered;
    final relayReadyForSos = relayReadyForUnicast && _hasFreshVerifiedRelayLink(nowS);
    for (final item in List<PendingDtnOutboxItem>.from(_pendingOutbox)) {
      if (item.isBroadcast && item.relayConfirmed && item.attempts >= 2) {
        continue;
      }
      final due = forceImmediate
          ? (item.attempts == 0 || nowS - item.lastAttemptS >= 5)
          : (nowS - item.lastAttemptS >= dtnRetryIntervalSeconds);
      if (!due || item.attempts >= 8) continue;

      final allowRelaySend = !item.isBroadcast || !item.relayConfirmed;
      final sent = await _fanOutWireHex(
        item.wireHex,
        isSos: item.isBroadcast,
        sendToRelayWs: allowRelaySend,
      );
      if (sent > 0 ||
          (!item.isBroadcast && relayReadyForUnicast) ||
          (item.isBroadcast && allowRelaySend && relayReadyForSos)) {
        item.lastAttemptS = nowS;
        item.attempts += 1;
        retried += 1;
      }
    }
    if (retried > 0) {
      _persistLocalState();
      _log(
          '[DTN-ARQ] Transmitted $retried unacknowledged frame(s) (${_pendingOutbox.length} retained in DTN outbox)');
      _safeNotify();
    }
  }

  /// Processes any inbound `Wire v2` (`48B` header) frame via KCI-hardened `inspectSignedFrame` (`H-7`, `H-10`).
  ///
  /// N-2: Returns [InboundWireResult.rejected] when verification fails, [InboundWireResult.duplicate] for a
  /// verified frame already seen (replay / echo — nothing is processed), and [InboundWireResult.freshVerified]
  /// only for a verified frame seen for the first time. Callers that learn state from the sender (e.g. UDP
  /// endpoint registration) must require [InboundWireResult.freshVerified].
  InboundWireResult handleInboundWireHex(
    String wireHex, {
    String? explicitSenderEd25519Hex,
    String? explicitSenderX25519Hex,
    String? explicitSenderAlias,
    String transportLabel = 'MESH',
    String? blePeerAddress,
  }) {
    String senderEd = '';
    String senderX = '';
    String? senderAlias = explicitSenderAlias;
    if (wireHex.length >= 96) {
      final sourceDestHex = wireHex.substring(64, 96).toLowerCase();
      final idx =
          contacts.indexWhere((c) => c.destHex.toLowerCase() == sourceDestHex);
      if (idx >= 0) {
        // C-4 & P2-10: Always use pinned contact keys (`ed25519Hex` + `x25519Hex`) over untrusted metadata!
        senderEd = contacts[idx].ed25519Hex;
        senderX = contacts[idx].x25519Hex;
        senderAlias ??= contacts[idx].alias;
      } else if (explicitSenderEd25519Hex != null &&
          explicitSenderX25519Hex != null &&
          bridge.verifyPeerBinding(
            destHex: sourceDestHex,
            ed25519Hex: explicitSenderEd25519Hex,
            x25519Hex: explicitSenderX25519Hex,
          )) {
        senderEd = explicitSenderEd25519Hex;
        senderX = explicitSenderX25519Hex;
      }
    }

    // H-7 & H-10: `inspectSignedFrame` runs cryptographic verification BEFORE dedup/self-echo
    // and enforces KCI-signed `open_signed_message` + DestinationId binding on inbound DMs!
    final info = bridge.inspectSignedFrame(
      wireFrameHex: wireHex,
      knownSenderEd25519Hex: senderEd,
      knownSenderX25519Hex: senderX,
    );
    if (info['valid'] != true) {
      return InboundWireResult.rejected;
    }
    if (info['duplicate'] == true) {
      return InboundWireResult.duplicate;
    }

    if (transportLabel.toUpperCase().startsWith('BLE')) {
      final nowS = _unixNowS();
      if (blePeerAddress != null && blePeerAddress.isNotEmpty) {
        _verifiedBlePeersLastRxS[blePeerAddress] = nowS;
        try {
          unawaited(_methodChannel.invokeMethod<bool>(
            'markBlePeerVerified',
            <String, dynamic>{'peerAddress': blePeerAddress},
          ));
        } catch (_) {}
      } else {
        _lastVerifiedBleAnonRxS = nowS;
      }
    }

    final frameType = info['frameType'] as String? ?? '';
    final hops = (info['hops'] as num?)?.toInt() ?? 1;
    final sourceHex = (info['sourceHex'] as String? ?? '').toLowerCase();

    if (frameType == 'announce') {
      final alias = info['alias'] as String? ?? 'Nearby Peer';
      final edHex = (info['ed25519PubHex'] as String? ?? '').toLowerCase();
      final xHex = (info['x25519PubHex'] as String? ?? '').toLowerCase();
      if (sourceHex.length == 32 && edHex.length == 64 && xHex.length == 64) {
        if (_upsertDiscoveredContact(
          MeshContact(
            alias: alias,
            destHex: sourceHex,
            ed25519Hex: edHex,
            x25519Hex: xHex,
            publicSubtitle:
                '$hops hop${hops == 1 ? "" : "s"} • Live $transportLabel Peer (Ed25519 + SEAD Verified)',
            seniorSubtitle: 'Connected nearby on $transportLabel radio',
            verified: false,
          ),
        )) {
          _log('[DISCOVERY/$transportLabel] Verified Ed25519+SEAD Announce from "$alias"');
          _safeNotify();
        }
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
            '[RX KCI-SIGNED E2EE/$transportLabel] Decrypted DM from $who ($hops hop${hops == 1 ? "" : "s"})');
        _safeNotify();
      }
      // L-07 & P2-09: Emit destination-signed 152B `DeliveryAckReceipt` back to sender!
      final ackWireHex = info['ackWireHex'] as String?;
      if (ackWireHex != null && ackWireHex.isNotEmpty) {
        unawaited(_fanOutWireHex(ackWireHex));
      }
    } else if (frameType == 'delivery_ack' && info['isForMe'] == true) {
      final ackedId = (info['ackedPacketId'] as num?)?.toInt();
      final receiptHex = info['receiptHex'] as String? ?? '';
      if (ackedId != null && receiptHex.length == deliveryAckReceiptHexLen) {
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
    return InboundWireResult.freshVerified;
  }

  @override
  void dispose() {
    _disposed = true;
    _relayRegisterDeadlineTimer?.cancel();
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
