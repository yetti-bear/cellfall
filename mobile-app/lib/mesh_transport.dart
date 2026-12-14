import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'mesh_ffi_bridge.dart';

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

/// Atomic local node-seed and DTN outbox persistence helper (`F-08`).
class MeshLocalStore {
  static const int maxPersistedDtnFrames = 128;

  static CellFallMeshBridge loadOrCreateBridge({
    File? stateFile,
    String? explicitLibraryPath,
  }) {
    String? savedSeedHex;
    List<String> existingDtn = const <String>[];
    if (stateFile != null && stateFile.existsSync()) {
      try {
        final decoded =
            jsonDecode(stateFile.readAsStringSync()) as Map<String, dynamic>;
        final candidate = decoded['seedHex'] as String?;
        if (candidate != null && candidate.length == 64) {
          savedSeedHex = candidate;
        }
        final rawOutbox = decoded['pendingDtnWireHex'];
        if (rawOutbox is List) {
          existingDtn = rawOutbox.whereType<String>().toList();
        }
      } catch (_) {}
    }

    final bridge = CellFallMeshBridge(
      explicitLibraryPath: explicitLibraryPath,
      seedHex: savedSeedHex,
    );

    if (stateFile != null && savedSeedHex == null) {
      saveState(
        stateFile: stateFile,
        seedHex: bridge.localNode.seedHex,
        pendingDtnWireHex: existingDtn,
      );
    }
    return bridge;
  }

  static List<String> loadPendingDtnOutbox(File? stateFile) {
    if (stateFile == null || !stateFile.existsSync()) {
      return <String>[];
    }
    try {
      final decoded =
          jsonDecode(stateFile.readAsStringSync()) as Map<String, dynamic>;
      final list = decoded['pendingDtnWireHex'];
      if (list is List) {
        return list
            .whereType<String>()
            .where((h) => h.isNotEmpty)
            .take(maxPersistedDtnFrames)
            .toList();
      }
    } catch (_) {}
    return <String>[];
  }

  static void saveState({
    required File stateFile,
    required String seedHex,
    required List<String> pendingDtnWireHex,
  }) {
    try {
      stateFile.parent.createSync(recursive: true);
      final bounded = pendingDtnWireHex.length > maxPersistedDtnFrames
          ? pendingDtnWireHex.sublist(
              pendingDtnWireHex.length - maxPersistedDtnFrames)
          : pendingDtnWireHex;
      final payload = jsonEncode(<String, dynamic>{
        'version': 2,
        'seedHex': seedHex,
        'pendingDtnWireHex': bounded,
      });
      final tmp = File('${stateFile.path}.tmp');
      tmp.writeAsStringSync(payload, flush: true);
      tmp.renameSync(stateFile.path);
    } catch (_) {}
  }
}

/// Multi-transport physical mesh coordinator unifying:
/// 1. Native Android Dual-Role BLE GATT (`MethodChannel` / `EventChannel`).
/// 2. Native Android Wi-Fi Direct (`WifiP2pManager`) + Local Subnet UDP `19150` datagram bus.
/// 3. `192.168.4.1` `Heltec V3` Pocket & Home Relay / `mesh-gateway` WebSocket sync (`/ws`).
class MeshTransportController extends ChangeNotifier {
  static const MethodChannel _methodChannel =
      MethodChannel('com.yettibear.cellfall/transport');
  static const EventChannel _eventChannel =
      EventChannel('com.yettibear.cellfall/transport_events');

  static const int maxUdpPeers = 64;
  static const int maxPendingDtnFrames = 128;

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

  // Persistent store-and-forward local DTN outbox (`F-08`)
  final List<String> pendingDtnWireHex = <String>[];

  // Contacts, messages, bulletins, and wire telemetry (`F-13`: clean in production, `[DEMO]`-gated in demoMode)
  final List<MeshContact> contacts = <MeshContact>[];
  final List<String> messages = <String>[];

  final List<String> operatorLog = <String>[
    '[RF] Wire v2 BLE + Wi-Fi P2P + 915 MHz SX1262 Multi-Transport Router ready.',
  ];

  StreamSubscription<dynamic>? _androidEventsSub;
  RawDatagramSocket? _udpSocket;
  final Set<UdpPeerEndpoint> _udpPeers = <UdpPeerEndpoint>{};
  WebSocket? _relayWs;
  StreamSubscription<dynamic>? _relayWsSub;
  bool _disposed = false;

  MeshTransportController({
    required this.bridge,
    this.localAlias = 'Citizen Mobile',
    String? initialRelayWsUrl,
    this.persistenceFile,
    this.demoMode = false,
  }) : relayWsUrl =
            initialRelayWsUrl ?? 'ws://${bridge.localNode.relayCaptiveHost}/ws' {
    pendingDtnWireHex.addAll(MeshLocalStore.loadPendingDtnOutbox(persistenceFile));
    if (persistenceFile != null) {
      _persistLocalState();
    }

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
          smsPhone: '+15035550199',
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
      messages.addAll(const <String>[
        '[DEMO] USGS / Multnomah EM: Burnside & Morrison bridges closed. Water & medical triage open at Lincoln High.',
        '[DEMO] Maya Lin (Family — Verified): Cell service is out across town—let us know your status over CellFall™!',
      ]);
    } else {
      messages.add(
        'CellFall™ Off-Grid Radio ready. Enable BLE, Wi-Fi Direct, or sync with a 192.168.4.1 Relay to discover nearby contacts.',
      );
    }
  }

  void _persistLocalState() {
    final file = persistenceFile;
    if (file == null) return;
    MeshLocalStore.saveState(
      stateFile: file,
      seedHex: bridge.localNode.seedHex,
      pendingDtnWireHex: pendingDtnWireHex,
    );
  }

  void _recordUdpPeer(InternetAddress address, int port) {
    final ep = UdpPeerEndpoint(address, port);
    if (_udpPeers.contains(ep)) return;
    if (_udpPeers.length >= maxUdpPeers) {
      _udpPeers.remove(_udpPeers.first);
    }
    _udpPeers.add(ep);
  }

  /// Total live physical transport links currently active.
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
        'Relay Connected ($activeRepeaters Repeaters • ${relayBatteryVolts}V)'
      else if (bleRunning || udpRunning)
        'BLE Peers: $blePeersConnected • UDP:${udpRunning ? udpBoundPort : "off"}'
      else
        'Offline Standby (DTN Queued: ${pendingDtnWireHex.length})',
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
        <String, dynamic>{'enable': enable},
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
        _log('[BLE] Connected $addr (ATT MTU $mtu B) -> exchanging Announce');
        _safeNotify();
        unawaited(broadcastSignedAnnounce());
        unawaited(_flushPendingDtnOutbox());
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
            _recordUdpPeer(
                ip,
                udpBoundPort > 0
                    ? udpBoundPort
                    : bridge.localNode.wifiP2pPort);
          }
        }
        _log('[WIFI-P2P] Group formed (GO: ${wifiDirectGroupOwnerIp ?? "local"})');
        _safeNotify();
        unawaited(broadcastSignedAnnounce());
        unawaited(_flushPendingDtnOutbox());
        break;
      case 'captive_wifi_bound':
        captiveWifiBound = (event['bound'] as bool?) ?? false;
        _log('[WIFI] Zero-internet Captive AP socket binding: $captiveWifiBound');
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
  // 2. Local Subnet / Wi-Fi Direct / HaLow UDP `19150` Mesh Bus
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
          if (dg == null || dg.data.isEmpty) return;
          _recordUdpPeer(dg.address, dg.port);
          handleInboundWireHex(
            _bytesToHex(dg.data),
            transportLabel: 'UDP:${dg.port}',
          );
        }
      });

      _log('[UDP] High-BW 1400B Mesh socket listening on UDP port $udpBoundPort');
      _safeNotify();
      await broadcastSignedAnnounce();
      await _flushPendingDtnOutbox();
      return udpBoundPort;
    } catch (e) {
      _log('[UDP] Failed to bind UDP port $targetPort: $e');
      _safeNotify();
      return 0;
    }
  }

  void addExplicitUdpPeer(InternetAddress address, int port) {
    _recordUdpPeer(address, port);
  }

  Future<void> stopUdpMesh() async {
    _udpSocket?.close();
    _udpSocket = null;
    udpRunning = false;
    udpBoundPort = 0;
    _udpPeers.clear();
    _safeNotify();
  }

  int _transmitUdpBytes(Uint8List raw, {bool includeBroadcast = true}) {
    final sock = _udpSocket;
    if (sock == null) return 0;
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

      ws.add(jsonEncode(<String, dynamic>{'type': 'register_portal_client'}));
      await _flushPendingDtnOutbox();
      return true;
    } catch (e) {
      relayConnected = false;
      _log('[RELAY] Offline ($relayWsUrl unreachable — queuing in local DTN)');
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
        channelUtilPct =
            (msg['channelUtilPct'] as num?)?.toInt() ?? channelUtilPct;
        relayBatteryVolts =
            (msg['batteryVolts'] as String?) ?? relayBatteryVolts;
        activeRepeaters =
            (msg['activeRepeaters'] as num?)?.toInt() ?? activeRepeaters;

        final peersList = msg['peers'] as List<dynamic>? ?? const <dynamic>[];
        for (final item in peersList.whereType<Map>()) {
          final destHex = (item['destHex'] as String? ?? '').toLowerCase();
          final xHex = (item['x25519Hex'] as String? ?? '').toLowerCase();
          final alias = item['alias'] as String? ?? 'Mesh Node';
          final hops = (item['hops'] as num?)?.toInt() ?? 1;
          final snr = (item['snrDb'] as num?)?.toInt() ?? 0;
          // Do NOT blindly mark relay-advertised peers as verified unless already confirmed out-of-band (`F-03`).
          if (destHex.length == 32 && xHex.length == 64) {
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

        final bulls = msg['bulletins'] as List<dynamic>? ?? const <dynamic>[];
        for (final b in bulls.whereType<Map>()) {
          final src = b['source'] as String? ?? 'ALERT';
          final sum = b['summary'] as String? ?? '';
          final line = '$src: $sum';
          if (sum.isNotEmpty && !messages.contains(line)) {
            messages.add(line);
          }
        }
        _safeNotify();
        break;

      case 'rx_wire_frame':
        final wireHex = msg['wireHex'] as String? ?? '';
        final senderX = (msg['senderX25519Hex'] as String? ?? '').toLowerCase();
        final senderAlias = msg['senderAlias'] as String?;
        final senderDest = (msg['senderDestHex'] as String?)?.toLowerCase();
        if (senderDest != null &&
            senderDest.length == 32 &&
            senderX.length == 64 &&
            senderAlias != null) {
          _upsertDiscoveredContact(
            MeshContact(
              alias: senderAlias,
              destHex: senderDest,
              x25519Hex: senderX,
              publicSubtitle: 'Relayed via 915 MHz LoRa (Unverified Peer)',
              seniorSubtitle: 'Connected via neighborhood radio',
              verified: false,
            ),
          );
        }
        if (wireHex.isNotEmpty) {
          handleInboundWireHex(
            wireHex,
            explicitSenderX25519Hex: senderX,
            explicitSenderAlias: senderAlias,
            transportLabel: 'LORA-RELAY',
          );
        }
        break;

      case 'rf_tx_queued':
        final toaMs = (msg['toaMs'] as num?)?.toInt() ?? 0;
        _log('[RF-TX] Relay queued frame for 915 MHz LoRa TX (est. ToA ${toaMs}ms)');
        _safeNotify();
        break;

      case 'delivery_ack':
        final hops = (msg['hops'] as num?)?.toInt() ?? 1;
        final toaMs = (msg['toaMs'] as num?)?.toInt() ?? 0;
        final receiptHex = msg['receiptHex'] as String? ?? '';
        if (receiptHex.length >= 296) {
          _log('[ACK-VERIFIED] Destination-signed DeliveryAckReceipt confirmed ($hops hops, ToA ${toaMs}ms)');
        } else {
          _log('[RF-RELAY] Relay forwarded frame ($hops hops, ToA ${toaMs}ms — awaiting signed receipt)');
        }
        _safeNotify();
        break;

      case 'sms_relay_result':
        smsQuotaLeft =
            (msg['quotaRemaining'] as num?)?.toInt() ?? smsQuotaLeft;
        final note = msg['message'] as String? ?? 'Starlink SMS updated';
        _log('[STARLINK-SMS] $note ($smsQuotaLeft/hr left)');
        _safeNotify();
        break;
    }
  }

  // ---------------------------------------------------------------------------
  // 4. Unified Cryptographic Dispatch, Discovery & Multi-Hop Bridging
  // ---------------------------------------------------------------------------

  /// Keys contacts strictly by cryptographic `destHex` (`F-03`), NEVER overwriting a contact by display `alias`
  /// and never allowing an untrusted gossip frame to overwrite an existing verified contact's X25519 key.
  void _upsertDiscoveredContact(MeshContact incoming) {
    final normalizedDest = incoming.destHex.toLowerCase();
    if (normalizedDest == bridge.localNode.destinationId.toLowerCase()) return;

    final existingByDest =
        contacts.indexWhere((c) => c.destHex.toLowerCase() == normalizedDest);
    if (existingByDest >= 0) {
      final current = contacts[existingByDest];
      if (current.verified) {
        contacts[existingByDest] = current.copyWith(
          publicSubtitle: incoming.publicSubtitle,
          seniorSubtitle: incoming.seniorSubtitle,
        );
      } else {
        contacts[existingByDest] = incoming;
      }
      return;
    }
    contacts.add(incoming);
  }

  Future<void> broadcastSignedAnnounce() async {
    final wireHex = bridge.buildAnnounceHex(alias: localAlias);
    if (wireHex.isEmpty) return;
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
        _enqueueDtnOutbox(wireHex);
      }
    }

    final summary = linksUsed > 0
        ? '✓ Transmitted SOS: "$headline" across $linksUsed live radio link(s).'
        : 'Queued SOS: "$headline" in local DTN outbox (will transmit on next radio link).';
    messages.insert(0, summary);
    _log(
      linksUsed > 0
          ? '[TX P0_SOS] Dispatched ${wireHex.length ~/ 2}B Triage frame across $linksUsed live radio link(s)'
          : '[DTN QUEUED P0_SOS] Stored ${wireHex.length ~/ 2}B Triage frame for next radio contact',
    );
    _safeNotify();
    return summary;
  }

  void _enqueueDtnOutbox(String wireHex) {
    if (wireHex.isEmpty) return;
    if (pendingDtnWireHex.length >= maxPendingDtnFrames) {
      pendingDtnWireHex.removeAt(0);
    }
    pendingDtnWireHex.add(wireHex);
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
      if (smsQuotaLeft <= 0) return null;
      if (!relayConnected || _relayWs == null) {
        final offlineNotice =
            'To ${peer.alias}: "$text" — Cannot send Starlink SMS while disconnected from a Gateway Relay.';
        messages.insert(0, offlineNotice);
        _log('[TX SMS] Offline — connect to a Starlink Gateway Relay to send carrier SMS');
        _safeNotify();
        return offlineNotice;
      }

      final signedJson = bridge.buildSignedSmsRelayJson(
        toPhone: peer.smsPhone ?? '+15035550199',
        body: text,
      );
      _relayWs!.add(signedJson);
      final summary =
          'To ${peer.alias}: "$text" — ✓ Submitted signed Starlink SMS request to Gateway.';
      messages.insert(0, summary);
      _log('[TX SMS] Sent Ed25519-signed tx_sms_relay -> ${peer.alias}');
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
    if (linksUsed == 0 && wireHex.isNotEmpty) {
      _enqueueDtnOutbox(wireHex);
    }

    final String summary;
    if (linksUsed > 0) {
      summary = seniorMode
          ? 'To ${peer.alias}: "$text" — ✓ Sent to neighborhood radio (arrives even if their phone is off).'
          : 'To ${peer.alias}: "$text" — ✓ Transmitted (${wireHex.length ~/ 2}B Wire v2 Dual-X25519 AEAD across $linksUsed link(s)).';
      _log('[TX -> ${peer.alias}] Transmitted ${wireHex.length ~/ 2}B across $linksUsed live link(s)');
    } else {
      summary = seniorMode
          ? 'To ${peer.alias}: "$text" — Saved safely on your phone (will send automatically when a radio connects).'
          : 'To ${peer.alias}: "$text" — Queued in local DTN outbox (${wireHex.length ~/ 2}B Wire v2 AEAD).';
      _log('[DTN QUEUED -> ${peer.alias}] Stored ${wireHex.length ~/ 2}B in persistent outbox');
    }
    messages.insert(0, summary);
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

    // 1. BLE GATT Central + Peripheral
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

    // 2. UDP 19150 Wi-Fi Direct / Local SoftAP / HaLow
    if (udpRunning) {
      final raw = _hexToBytes(wireHex);
      if (raw != null && _transmitUdpBytes(raw) > 0) {
        links += 1;
      }
    }

    // 3. 192.168.4.1 Heltec V3 Relay / mesh-gateway WebSocket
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

  Future<void> _flushPendingDtnOutbox() async {
    if (pendingDtnWireHex.isEmpty) return;
    final copy = List<String>.from(pendingDtnWireHex);
    pendingDtnWireHex.clear();
    int flushed = 0;
    for (final hex in copy) {
      final sent = await _fanOutWireHex(hex);
      if (sent > 0) {
        flushed += 1;
      } else {
        pendingDtnWireHex.add(hex);
      }
    }
    _persistLocalState();
    if (flushed > 0) {
      _log('[DTN] Flushed $flushed stored E2EE frame(s) across live mesh link');
      _safeNotify();
    }
  }

  /// Processes any inbound `Wire v2` (`48B` header) frame arriving from BLE GATT, UDP `19150`, or Relay WS.
  void handleInboundWireHex(
    String wireHex, {
    String? explicitSenderX25519Hex,
    String? explicitSenderAlias,
    String transportLabel = 'MESH',
  }) {
    // Wire v2 header places 16-byte `source` at bytes 32..48 -> hex chars 64..96 (`>= 96` hex chars).
    String senderX = explicitSenderX25519Hex ?? '';
    String? senderAlias = explicitSenderAlias;
    if (wireHex.length >= 96) {
      final sourceDestHex = wireHex.substring(64, 96).toLowerCase();
      final idx =
          contacts.indexWhere((c) => c.destHex.toLowerCase() == sourceDestHex);
      if (idx >= 0) {
        if (senderX.isEmpty) senderX = contacts[idx].x25519Hex;
        senderAlias ??= contacts[idx].alias;
      }
    }

    final info = bridge.inspectFrame(
      wireFrameHex: wireHex,
      knownSenderX25519Hex: senderX,
    );
    if (info['valid'] != true || info['duplicate'] == true) {
      return;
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
                '$hops hop${hops == 1 ? "" : "s"} • Live $transportLabel Peer (Ed25519 Signed)',
            seniorSubtitle: 'Connected nearby on $transportLabel radio',
            verified: false,
          ),
        );
        _log('[DISCOVERY/$transportLabel] Verified Ed25519 Announce from "$alias"');
        _safeNotify();
      }
    } else if (frameType == 'sos') {
      final note = info['note'] as String? ?? 'Emergency Check-In';
      final who = senderAlias ??
          (sourceHex.length >= 8 ? 'Node ${sourceHex.substring(0, 8)}' : 'Neighbor');
      final line = '[$transportLabel SOS • $hops hop${hops == 1 ? "" : "s"}] $who: $note';
      messages.insert(0, line);
      _log('[RX P0_SOS/$transportLabel] $who -> "$note"');
      _safeNotify();
    } else if (frameType == 'unicast' && info['isForMe'] == true) {
      final decrypted = info['decryptedUtf8'] as String?;
      if (decrypted != null && decrypted.isNotEmpty) {
        final who = senderAlias ??
            (sourceHex.length >= 8 ? 'Node ${sourceHex.substring(0, 8)}' : 'Peer');
        messages.insert(0, '$who: $decrypted');
        _log('[RX E2EE/$transportLabel] Decrypted DM from $who ($hops hop${hops == 1 ? "" : "s"})');
        _safeNotify();
      }
    } else if (frameType == 'delivery_ack' && info['isForMe'] == true) {
      final ackedId = info['ackedPacketId'];
      _log('[ACK-VERIFIED/$transportLabel] Signed DeliveryAckReceipt for packet #$ackedId ($hops hops)');
      _safeNotify();
    }

    // Multi-hop bridging across BLE GATT + UDP 19150 when hop_limit > 1
    final relayHex = info['relayWireHex'] as String?;
    if (relayHex != null && relayHex.isNotEmpty) {
      unawaited(_fanOutWireHex(relayHex, sendToRelayWs: false));
    }
  }

  @override
  void dispose() {
    _disposed = true;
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
