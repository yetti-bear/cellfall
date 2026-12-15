import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';

import 'mesh_ffi_bridge.dart';
import 'mesh_transport.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final stateFile = await MeshTransportController.resolvePlatformStateFile();
  CellFallMeshBridge? bootBridge;
  String? bootVaultError;
  try {
    bootBridge = await MeshTransportController.loadOrCreateAndroidAwareBridge(
      stateFile: stateFile,
    );
  } on CorruptNodeStateException catch (e) {
    bootVaultError = e.message;
  }
  runApp(CellFallApp(
    injectedBridge: bootBridge,
    initialVaultError: bootVaultError,
    autoStartTransports: true,
    persistenceFile: stateFile,
  ));
}

class CellFallApp extends StatefulWidget {
  final CellFallMeshBridge? injectedBridge;
  final MeshTransportController? injectedTransport;
  final File? persistenceFile;
  final String? initialVaultError;
  final bool autoStartTransports;
  final bool demoMode;

  const CellFallApp({
    super.key,
    this.injectedBridge,
    this.injectedTransport,
    this.persistenceFile,
    this.initialVaultError,
    this.autoStartTransports = false,
    this.demoMode = false,
  });

  @override
  State<CellFallApp> createState() => _CellFallAppState();
}

class _CellFallAppState extends State<CellFallApp> {
  bool _seniorMode = false;
  bool _daylightTheme = false;
  bool _extraLargeText = false;
  // M-14: the 2-step SOS confirmation is on by default in both General-Public and Senior-First modes and is
  // independent of Senior Mode; only the user's own Settings switch turns it off.
  bool _sosConfirmGuard = true;
  bool _showAdvancedRf = false;

  void _setSeniorMode(bool enabled) {
    setState(() {
      _seniorMode = enabled;
      _daylightTheme = enabled;
      _extraLargeText = enabled;
    });
  }

  @override
  Widget build(BuildContext context) {
    final baseTheme = _daylightTheme
        ? ThemeData.light().copyWith(
            scaffoldBackgroundColor: const Color(0xFFF6F4EF),
            colorScheme: const ColorScheme.light(
              primary: Color(0xFF0F764A),
              secondary: Color(0xFF1D4ED8),
              surface: Color(0xFFFFFFFF),
            ),
          )
        : ThemeData.dark().copyWith(
            scaffoldBackgroundColor: const Color(0xFF0C121B),
            colorScheme: const ColorScheme.dark(
              primary: Color(0xFF38BDF8),
              secondary: Color(0xFF4ADE80),
              surface: Color(0xFF131C29),
            ),
          );

    return MaterialApp(
      title: '$kBrandName Emergency Mesh',
      debugShowCheckedModeBanner: false,
      theme: baseTheme,
      builder: (context, child) {
        return MediaQuery(
          data: MediaQuery.of(context).copyWith(
            textScaler: TextScaler.linear(_extraLargeText ? 1.24 : 1.0),
          ),
          child: child ?? const SizedBox.shrink(),
        );
      },
      home: CellFallHomeScreen(
        key: ValueKey<String>('${widget.demoMode}_${widget.initialVaultError ?? ""}'),
        bridge: widget.injectedBridge,
        transport: widget.injectedTransport,
        persistenceFile: widget.persistenceFile,
        initialVaultError: widget.initialVaultError,
        autoStartTransports: widget.autoStartTransports,
        demoMode: widget.demoMode,
        seniorMode: _seniorMode,
        daylightTheme: _daylightTheme,
        extraLargeText: _extraLargeText,
        sosConfirmGuard: _sosConfirmGuard,
        showAdvancedRf: _showAdvancedRf,
        onToggleSeniorMode: _setSeniorMode,
        onToggleDaylight: (v) => setState(() => _daylightTheme = v),
        onToggleLargeText: (v) => setState(() => _extraLargeText = v),
        onToggleSosGuard: (v) => setState(() => _sosConfirmGuard = v),
        onToggleAdvancedRf: (v) => setState(() => _showAdvancedRf = v),
      ),
    );
  }
}

class CellFallHomeScreen extends StatefulWidget {
  final CellFallMeshBridge? bridge;
  final MeshTransportController? transport;
  final File? persistenceFile;
  final String? initialVaultError;
  final bool autoStartTransports;
  final bool demoMode;
  final bool seniorMode;
  final bool daylightTheme;
  final bool extraLargeText;
  final bool sosConfirmGuard;
  final bool showAdvancedRf;
  final ValueChanged<bool> onToggleSeniorMode;
  final ValueChanged<bool> onToggleDaylight;
  final ValueChanged<bool> onToggleLargeText;
  final ValueChanged<bool> onToggleSosGuard;
  final ValueChanged<bool> onToggleAdvancedRf;

  const CellFallHomeScreen({
    super.key,
    this.bridge,
    this.transport,
    this.persistenceFile,
    this.initialVaultError,
    this.autoStartTransports = false,
    this.demoMode = false,
    required this.seniorMode,
    required this.daylightTheme,
    required this.extraLargeText,
    required this.sosConfirmGuard,
    required this.showAdvancedRf,
    required this.onToggleSeniorMode,
    required this.onToggleDaylight,
    required this.onToggleLargeText,
    required this.onToggleSosGuard,
    required this.onToggleAdvancedRf,
  });

  @override
  State<CellFallHomeScreen> createState() => _CellFallHomeScreenState();
}

class _CellFallHomeScreenState extends State<CellFallHomeScreen> {
  CellFallMeshBridge? _bridge;
  MeshTransportController? _transport;
  TextEditingController? _relayUrlCtrl;
  final TextEditingController _msgCtrl = TextEditingController();
  final TextEditingController _recoveryPhraseCtrl = TextEditingController();

  String? _corruptVaultError;
  int _tabIndex = 0;
  int _selectedContactIdx = 0;
  bool _showHelpConfirm = false;
  int _pendingConfirmTriageCode = 1;
  String _pendingConfirmHeadline = 'URGENT MEDICAL HELP NEEDED AT MY HOME';
  String _pendingConfirmButtonLabel = 'Send Urgent Medical Alert';
  String? _latestConfirmationBanner;
  bool _physicalButtonDrillTested = false;

  @override
  void initState() {
    super.initState();
    if (widget.initialVaultError != null) {
      _corruptVaultError = widget.initialVaultError;
      return;
    }
    try {
      final loadedBridge = widget.bridge ??
          MeshLocalStore.loadOrCreateBridge(stateFile: widget.persistenceFile);
      final loadedTransport = widget.transport ??
          MeshTransportController(
            bridge: loadedBridge,
            persistenceFile: widget.persistenceFile,
            demoMode: widget.demoMode,
          );
      _bridge = loadedBridge;
      _transport = loadedTransport;
      _relayUrlCtrl = TextEditingController(text: loadedTransport.relayWsUrl);
      loadedTransport.addListener(_onTransportChanged);

      if (widget.autoStartTransports) {
        unawaited(_bootLiveTransports());
      }
    } on CorruptNodeStateException catch (e) {
      // P2-25: Fail closed on corrupt state file — NEVER silently overwrite the citizen's identity!
      _corruptVaultError = e.message;
    }
  }

  bool _restoreInFlight = false;

  /// M-05: Restore goes through `MeshTransportController.restoreFromPhraseAndroidAware`, which seals the restored
  /// seed in the AndroidKeyStore vault BEFORE writing any state and fails closed (nothing saved) if sealing fails.
  Future<void> _restoreFromPhraseAfterVaultError() async {
    final phrase = _recoveryPhraseCtrl.text.trim();
    if (phrase.isEmpty || _restoreInFlight) return;
    _restoreInFlight = true;
    try {
      final restoredBridge =
          await MeshTransportController.restoreFromPhraseAndroidAware(
        phrase: phrase,
        stateFile: widget.persistenceFile,
      );
      if (!mounted) {
        restoredBridge.dispose();
        return;
      }
      final restoredTransport = MeshTransportController(
        bridge: restoredBridge,
        persistenceFile: widget.persistenceFile,
        demoMode: widget.demoMode,
      );
      restoredTransport.addListener(_onTransportChanged);
      setState(() {
        _bridge = restoredBridge;
        _transport = restoredTransport;
        _relayUrlCtrl =
            TextEditingController(text: restoredTransport.relayWsUrl);
        _corruptVaultError = null;
      });
    } on CorruptNodeStateException catch (e) {
      // M-05: Sealing the restored seed failed — nothing was written; stay on the vault-error screen.
      if (!mounted) return;
      setState(() {
        _corruptVaultError = e.message;
      });
    } catch (_) {
      if (!mounted) return;
      setState(() {
        _corruptVaultError =
            'Invalid 24-word recovery phrase (or 12-word transfer phrase). Check spelling and try again.';
      });
    } finally {
      _restoreInFlight = false;
    }
  }

  Future<void> _bootLiveTransports() async {
    final t = _transport;
    if (t == null) return;
    await t.startAndroidBleAndWifiDirect(requestPerms: true);
    await t.startUdpMesh();
    await t.connectRelayWebSocket();
  }

  int _lastObservedSosSeq = 0;

  void _onTransportChanged() {
    final t = _transport;
    if (mounted && t != null) {
      setState(() {
        if (_selectedContactIdx >= t.contacts.length) {
          _selectedContactIdx = 0;
        }
        if (t.latestSosStatusSeq != _lastObservedSosSeq &&
            t.latestSosStatusBanner != null) {
          _lastObservedSosSeq = t.latestSosStatusSeq;
          _latestConfirmationBanner = t.latestSosStatusBanner;
        }
      });
    }
  }

  @override
  void dispose() {
    _transport?.removeListener(_onTransportChanged);
    if (widget.transport == null) {
      _transport?.dispose();
    }
    if (widget.bridge == null) {
      _bridge?.dispose();
    }
    _relayUrlCtrl?.dispose();
    _msgCtrl.dispose();
    _recoveryPhraseCtrl.dispose();
    super.dispose();
  }

  void _broadcastTriage({required int triageCode, required String headline}) {
    final t = _transport;
    if (t == null) return;
    setState(() {
      _showHelpConfirm = false;
    });
    unawaited(
      t
          .broadcastTriage(triageCode: triageCode, headline: headline)
          .then((summary) {
        if (mounted) {
          setState(() {
            _lastObservedSosSeq = t.latestSosStatusSeq;
            _latestConfirmationBanner = t.latestSosStatusBanner ?? summary;
          });
        }
      }),
    );
  }

  void _sendMessageText(String rawText) {
    final t = _transport;
    final text = rawText.trim();
    if (t == null || text.isEmpty || t.contacts.isEmpty) return;
    final peer = t.contacts[_selectedContactIdx];
    _msgCtrl.clear();
    unawaited(
      t
          .sendDirectMessage(
        peer: peer,
        rawText: text,
        seniorMode: widget.seniorMode,
      )
          .then((summary) {
        if (mounted && summary != null) {
          setState(() {
            _latestConfirmationBanner = summary;
          });
        }
      }),
    );
  }

  @override
  Widget build(BuildContext context) {
    if (_corruptVaultError != null) {
      return Scaffold(
        appBar: AppBar(title: const Text('$kBrandUpper // IDENTITY RECOVERY')),
        body: Padding(
          padding: const EdgeInsets.all(18),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              const Text(
                'Local Identity File Needs Recovery (Fail-Closed Protection)',
                key: Key('corrupt-vault-title'),
                style: TextStyle(fontSize: 18, fontWeight: FontWeight.bold),
              ),
              const SizedBox(height: 8),
              Text(_corruptVaultError!),
              const SizedBox(height: 14),
              TextField(
                key: const Key('recovery-phrase-input'),
                controller: _recoveryPhraseCtrl,
                decoration: const InputDecoration(
                  labelText:
                      'Enter your 24-word CellFall™ recovery phrase (or 12-word transfer phrase)',
                  border: OutlineInputBorder(),
                ),
              ),
              const SizedBox(height: 12),
              ElevatedButton(
                key: const Key('btn-restore-corrupt-vault'),
                onPressed: () => unawaited(_restoreFromPhraseAfterVaultError()),
                child: const Text('Restore My Identity'),
              ),
            ],
          ),
        ),
      );
    }

    final bridge = _bridge!;
    final transport = _transport!;
    final appBarTitle = widget.seniorMode
        ? '${bridge.localNode.brandUpper} // FAMILY RADIO'
        : '${bridge.localNode.brandUpper} // EMERGENCY MESH';

    return Scaffold(
      appBar: AppBar(
        title: Text(appBarTitle),
        actions: <Widget>[
          if (widget.demoMode)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 12, horizontal: 4),
              child: Chip(
                label: Text('DEMO', style: TextStyle(fontSize: 11)),
              ),
            ),
          if (widget.seniorMode)
            const Padding(
              padding: EdgeInsets.symmetric(vertical: 12, horizontal: 4),
              child: Chip(
                label: Text('Senior Mode ON', style: TextStyle(fontSize: 12)),
              ),
            ),
          IconButton(
            key: const Key('btn-appbar-settings'),
            tooltip: 'Settings & Senior-First Mode',
            onPressed: () => setState(() => _tabIndex = 2),
            icon: const Icon(Icons.settings),
          ),
        ],
        bottom: PreferredSize(
          preferredSize: const Size.fromHeight(26),
          child: Padding(
            padding: const EdgeInsets.only(bottom: 7, left: 16, right: 16),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Text(
                transport.buildStatusSummary(seniorMode: widget.seniorMode),
                style:
                    const TextStyle(fontSize: 12.5, fontWeight: FontWeight.w700),
              ),
            ),
          ),
        ),
      ),
      body: IndexedStack(
        index: _tabIndex,
        children: <Widget>[
          _buildMessagingAndTriageTab(transport),
          _buildReadinessAndDiagnosticsTab(bridge, transport),
          _buildSettingsTab(),
        ],
      ),
      bottomNavigationBar: BottomNavigationBar(
        currentIndex: _tabIndex,
        onTap: (i) => setState(() => _tabIndex = i),
        items: const <BottomNavigationBarItem>[
          BottomNavigationBarItem(
            icon: Icon(Icons.forum_outlined),
            label: 'Messages & SOS',
          ),
          BottomNavigationBarItem(
            icon: Icon(Icons.fact_check_outlined),
            label: 'Readiness',
          ),
          BottomNavigationBarItem(
            icon: Icon(Icons.settings_outlined),
            label: 'Settings',
          ),
        ],
      ),
    );
  }

  Widget _buildMessagingAndTriageTab(MeshTransportController transport) {
    final contacts = transport.contacts;
    final MeshContact? activePeer =
        contacts.isNotEmpty ? contacts[_selectedContactIdx] : null;

    return ListView(
      key: const Key('main-scroll-view'),
      padding: const EdgeInsets.all(14),
      children: <Widget>[
        if (widget.seniorMode)
          Row(
            children: <Widget>[
              Expanded(
                child: SizedBox(
                  height: 62,
                  child: ElevatedButton.icon(
                    key: const Key('btn-im-okay'),
                    onPressed: () => _broadcastTriage(
                      triageCode: 0,
                      headline: 'I am OKAY and safe at home.',
                    ),
                    icon: const Icon(Icons.check_circle_outline),
                    label: const Text("I'm Okay"),
                  ),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: SizedBox(
                  height: 62,
                  child: ElevatedButton.icon(
                    key: const Key('btn-need-help'),
                    onPressed: () {
                      if (!widget.sosConfirmGuard) {
                        _broadcastTriage(
                          triageCode: 1,
                          headline: 'URGENT MEDICAL HELP NEEDED AT MY HOME',
                        );
                        return;
                      }
                      setState(() {
                        if (_showHelpConfirm && _pendingConfirmTriageCode == 1) {
                          _showHelpConfirm = false;
                        } else {
                          _pendingConfirmTriageCode = 1;
                          _pendingConfirmHeadline =
                              'URGENT MEDICAL HELP NEEDED AT MY HOME';
                          _pendingConfirmButtonLabel =
                              'Send Urgent Medical Alert';
                          _showHelpConfirm = true;
                        }
                      });
                    },
                    icon: const Icon(Icons.health_and_safety_outlined),
                    label: const Text('I Need Help'),
                  ),
                ),
              ),
            ],
          )
        else
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              ElevatedButton.icon(
                key: const Key('btn-pub-safe'),
                onPressed: () => _broadcastTriage(
                  triageCode: 0,
                  headline: 'SAFE at current location',
                ),
                icon: const Icon(Icons.check_circle_outline, size: 18),
                label: const Text("I'm Safe"),
              ),
              ElevatedButton.icon(
                key: const Key('btn-pub-medical'),
                onPressed: () {
                  if (widget.sosConfirmGuard) {
                    setState(() {
                      _pendingConfirmTriageCode = 1;
                      _pendingConfirmHeadline = 'URGENT MEDICAL SOS';
                      _pendingConfirmButtonLabel = 'Send Urgent Medical Alert';
                      _showHelpConfirm = true;
                    });
                  } else {
                    _broadcastTriage(
                      triageCode: 1,
                      headline: 'URGENT MEDICAL SOS',
                    );
                  }
                },
                icon: const Icon(Icons.medical_services_outlined, size: 18),
                label: const Text('Medical SOS'),
              ),
              OutlinedButton.icon(
                key: const Key('btn-pub-hazard'),
                onPressed: () {
                  if (widget.sosConfirmGuard) {
                    setState(() {
                      _pendingConfirmTriageCode = 2;
                      _pendingConfirmHeadline = 'HAZARD / ROAD BLOCKED nearby';
                      _pendingConfirmButtonLabel = 'Send Hazard Alert';
                      _showHelpConfirm = true;
                    });
                  } else {
                    _broadcastTriage(
                      triageCode: 2,
                      headline: 'HAZARD / ROAD BLOCKED nearby',
                    );
                  }
                },
                icon: const Icon(Icons.warning_amber_rounded, size: 18),
                label: const Text('Hazard'),
              ),
              OutlinedButton.icon(
                key: const Key('btn-pub-shelter'),
                onPressed: () => _broadcastTriage(
                  triageCode: 3,
                  headline: 'SHELTER / WATER OPEN here',
                ),
                icon: const Icon(Icons.night_shelter_outlined, size: 18),
                label: const Text('Shelter'),
              ),
            ],
          ),
        if (_latestConfirmationBanner != null) ...<Widget>[
          const SizedBox(height: 10),
          Card(
            key: const Key('above-fold-confirmation'),
            child: Padding(
              padding: const EdgeInsets.all(11),
              child: Text(
                _latestConfirmationBanner!,
                style: const TextStyle(fontWeight: FontWeight.bold),
              ),
            ),
          ),
        ],
        if (_showHelpConfirm) ...<Widget>[
          const SizedBox(height: 10),
          Card(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  const Text(
                    'Please confirm your alert (prevents accidental taps):',
                    style: TextStyle(fontWeight: FontWeight.bold),
                  ),
                  const SizedBox(height: 8),
                  ElevatedButton(
                    key: const Key('btn-confirm-medical'),
                    onPressed: () => _broadcastTriage(
                      triageCode: _pendingConfirmTriageCode,
                      headline: _pendingConfirmHeadline,
                    ),
                    child: Text(_pendingConfirmButtonLabel),
                  ),
                  TextButton(
                    key: const Key('btn-cancel-medical'),
                    onPressed: () => setState(() => _showHelpConfirm = false),
                    child: const Text('Cancel (Pressed by Mistake)'),
                  ),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        Text(
          widget.seniorMode
              ? 'Tap Who You Want to Message:'
              : 'Contacts & Mesh Channels:',
          style: const TextStyle(fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 6),
        if (contacts.isEmpty)
          const Card(
            key: Key('empty-contacts-card'),
            child: Padding(
              padding: EdgeInsets.all(14),
              child: Text(
                'No nearby mesh contacts discovered yet. Open Readiness to enable BLE GATT, Wi-Fi Direct, or 192.168.4.1 Relay discovery.',
              ),
            ),
          )
        else
          ...List<Widget>.generate(contacts.length, (i) {
            final c = contacts[i];
            final selected = i == _selectedContactIdx;
            return Card(
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(10),
                side: BorderSide(
                  width: selected ? 2.2 : 1.0,
                  color: selected
                      ? Theme.of(context).colorScheme.secondary
                      : Colors.grey.shade500,
                ),
              ),
              child: ListTile(
                onTap: () => setState(() => _selectedContactIdx = i),
                title: Text(
                  c.alias,
                  style: const TextStyle(fontWeight: FontWeight.bold),
                ),
                subtitle: Text(
                    widget.seniorMode ? c.seniorSubtitle : c.publicSubtitle),
                trailing: Chip(
                  label: Text(
                    c.verified ? '✓ Verified' : 'Unverified',
                    style: const TextStyle(fontSize: 12),
                  ),
                ),
              ),
            );
          }),
        if (activePeer != null && !activePeer.verified)
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 6),
            child: Text(
              'Caution: Unverified local peer — confirm identity before sharing sensitive details.',
              style: TextStyle(fontWeight: FontWeight.w600),
            ),
          ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            ActionChip(
              label: const Text('"I am safe at home."'),
              onPressed: activePeer == null
                  ? null
                  : () => _sendMessageText('I am safe at home.'),
            ),
            ActionChip(
              label: const Text('"Are you okay?"'),
              onPressed: activePeer == null
                  ? null
                  : () => _sendMessageText('Are you okay?'),
            ),
            ActionChip(
              label: const Text('🎤 Voice Memo'),
              onPressed: activePeer == null
                  ? null
                  : () => _sendMessageText(
                      '[Codec2 Voice Memo — 5s]: Safe here, power is out.'),
            ),
          ],
        ),
        const SizedBox(height: 10),
        Row(
          children: <Widget>[
            Expanded(
              child: TextField(
                key: const Key('dm-input'),
                controller: _msgCtrl,
                enabled: activePeer != null,
                decoration: InputDecoration(
                  hintText: activePeer != null
                      ? 'Message ${activePeer.alias}...'
                      : 'Discover a nearby peer to message...',
                  border: const OutlineInputBorder(),
                ),
              ),
            ),
            const SizedBox(width: 8),
            SizedBox(
              height: 50,
              child: ElevatedButton(
                key: const Key('dm-send-btn'),
                onPressed: activePeer == null
                    ? null
                    : () => _sendMessageText(_msgCtrl.text),
                child: const Text('Send'),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        ...transport.messages.map(
          (m) => Card(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Text(m),
            ),
          ),
        ),
        const SizedBox(height: 8),
        const Padding(
          padding: EdgeInsets.symmetric(vertical: 4, horizontal: 4),
          child: Text(
            'Safety Notice: CellFall™ is a peer-to-peer community off-grid radio tool and is NOT a replacement for 911 or official emergency dispatch. Always contact 911 first whenever cellular or landline service is available.',
            key: Key('non-911-disclaimer'),
            style: TextStyle(fontSize: 12),
          ),
        ),
      ],
    );
  }

  Widget _buildReadinessAndDiagnosticsTab(
    CellFallMeshBridge bridge,
    MeshTransportController transport,
  ) {
    final computedChecks = <MapEntry<String, bool>>[
      MapEntry<String, bool>(
        'Native Rust Wire v2 E2EE & 16-Bit Micro-PoW Engine Loaded',
        bridge.localNode.nativeRustBacked,
      ),
      MapEntry<String, bool>(
        'Persistent Off-Grid Cryptographic Identity Seed Active',
        bridge.localNode.seedHex.length == 64,
      ),
      MapEntry<String, bool>(
        'Live Off-Grid Radio Link Active (BLE / Wi-Fi P2P / 192.168.4.1 Relay)',
        transport.activePhysicalLinkCount > 0,
      ),
    ];

    return ListView(
      key: const Key('readiness-scroll-view'),
      padding: const EdgeInsets.all(14),
      children: <Widget>[
        const Text(
          'Live Off-Grid Physical Radios',
          style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16),
        ),
        const SizedBox(height: 8),
        Card(
          child: Padding(
            padding: const EdgeInsets.all(12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: <Widget>[
                SwitchListTile(
                  key: const Key('btn-toggle-android-ble'),
                  contentPadding: EdgeInsets.zero,
                  title: const Text(
                    'BLE GATT & Wi-Fi Direct Radio',
                    style: TextStyle(fontWeight: FontWeight.bold),
                  ),
                  subtitle: Text(
                    transport.bleRunning
                        ? 'Active • ${transport.blePeersConnected} BLE peer(s) • Wi-Fi P2P ${transport.wifiDirectRunning ? "Scanning" : "Idle"}'
                        : 'Dual-role BLE GATT (${bridge.localNode.bleServiceUuid.substring(0, 8)}…) + Android Wi-Fi Direct',
                  ),
                  value: transport.bleRunning || transport.wifiDirectRunning,
                  onChanged: (enable) {
                    if (enable) {
                      unawaited(transport.startAndroidBleAndWifiDirect());
                    } else {
                      unawaited(transport.stopAndroidBleAndWifiDirect());
                    }
                  },
                ),
                if (transport.wifiDirectPeers.isNotEmpty) ...<Widget>[
                  const SizedBox(height: 4),
                  ...transport.wifiDirectPeers.map(
                    (p) => ListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      title: Text(p.deviceName),
                      subtitle: Text(p.deviceAddress),
                      trailing: OutlinedButton(
                        onPressed: () => unawaited(
                            transport.connectWifiDirectPeer(p.deviceAddress)),
                        child: const Text('Link P2P'),
                      ),
                    ),
                  ),
                ],
                const Divider(),
                SwitchListTile(
                  key: const Key('btn-toggle-udp-mesh'),
                  contentPadding: EdgeInsets.zero,
                  title: const Text(
                    'Local Wi-Fi / HaLow UDP 19150 Mesh',
                    style: TextStyle(fontWeight: FontWeight.bold),
                  ),
                  subtitle: Text(
                    transport.udpRunning
                        ? 'Listening on UDP port ${transport.udpBoundPort} (1400B MTU)'
                        : 'High-bandwidth 1400B local subnet & Wi-Fi P2P datagram bus',
                  ),
                  value: transport.udpRunning,
                  onChanged: (enable) {
                    if (enable) {
                      unawaited(transport.startUdpMesh());
                    } else {
                      unawaited(transport.stopUdpMesh());
                    }
                  },
                ),
                const Divider(),
                const Text(
                  'Pocket / Home Relay ("Emergency-Text-Network" 192.168.4.1)',
                  style: TextStyle(fontWeight: FontWeight.bold),
                ),
                const SizedBox(height: 6),
                Row(
                  children: <Widget>[
                    Expanded(
                      child: TextField(
                        key: const Key('input-relay-ws-url'),
                        controller: _relayUrlCtrl,
                        decoration: const InputDecoration(
                          isDense: true,
                          labelText: 'Relay / Gateway WebSocket URL',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ),
                    const SizedBox(width: 8),
                    ElevatedButton(
                      key: const Key('btn-connect-relay-ws'),
                      onPressed: () {
                        if (transport.relayConnected) {
                          unawaited(transport.disconnectRelayWebSocket());
                        } else {
                          unawaited(transport.connectRelayWebSocket(
                              url: _relayUrlCtrl?.text));
                        }
                      },
                      child:
                          Text(transport.relayConnected ? 'Disconnect' : 'Sync'),
                    ),
                  ],
                ),
                const SizedBox(height: 6),
                Text(
                  transport.relayConnected
                      ? '✓ Relay Synced (${transport.relayBatteryVolts} • ${transport.activeRepeaters} Repeaters)'
                      : 'DTN ARQ Outbox: ${transport.pendingDtnWireHex.length} encrypted frame(s) retained awaiting signed ACK',
                  style: const TextStyle(fontSize: 12.5),
                ),
              ],
            ),
          ),
        ),
        const SizedBox(height: 12),
        const Text(
          'Live System & Pre-Outage Readiness',
          style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16),
        ),
        const SizedBox(height: 8),
        ...computedChecks.map(
          (entry) => CheckboxListTile(
            title: Text(entry.key),
            value: entry.value,
            onChanged: null,
          ),
        ),
        CheckboxListTile(
          key: const Key('chk-physical-relay-drill'),
          title: const Text(
              '2-Second Physical "I\'m Okay" Relay Button Tested (User Drill)'),
          value: _physicalButtonDrillTested,
          onChanged: (val) =>
              setState(() => _physicalButtonDrillTested = val ?? false),
        ),
        if (widget.showAdvancedRf) ...<Widget>[
          const Divider(),
          Card(
            child: ListTile(
              title:
                  const Text('Node Cryptographic ID & 24-Word Recovery Phrase'),
              subtitle: Text(
                'ID: ${bridge.localNode.destinationId.substring(0, 14)}...\n'
                'Backup: ${bridge.localNode.transferPhrase.isEmpty ? "(Hardware-sealed 256-bit seed)" : bridge.localNode.transferPhrase}\n'
                'Engine: Native Rust Wire v2 KCI-Signed FFI',
              ),
              trailing: OutlinedButton(
                key: const Key('btn-send-announce'),
                onPressed: () => unawaited(transport.broadcastSignedAnnounce()),
                child: const Text('Announce'),
              ),
            ),
          ),
          ...transport.operatorLog.map((line) => Padding(
                padding: const EdgeInsets.symmetric(vertical: 3),
                child: Text(line, style: const TextStyle(fontSize: 12)),
              )),
        ],
      ],
    );
  }

  Widget _buildSettingsTab() {
    return ListView(
      key: const Key('settings-scroll-view'),
      padding: const EdgeInsets.all(14),
      children: <Widget>[
        const Text(
          'Settings & Accessibility',
          style: TextStyle(fontWeight: FontWeight.bold, fontSize: 17),
        ),
        const SizedBox(height: 8),
        Card(
          child: SwitchListTile(
            key: const Key('switch-senior-mode'),
            title: const Text(
              'Senior-First Mode',
              style: TextStyle(fontWeight: FontWeight.bold),
            ),
            subtitle: const Text(
              'Simplified 2-button check-in, Daylight High-Contrast colors, larger print, and 2-step accidental-tap SOS guard.',
            ),
            value: widget.seniorMode,
            onChanged: widget.onToggleSeniorMode,
          ),
        ),
        const SizedBox(height: 8),
        Card(
          child: Column(
            children: <Widget>[
              SwitchListTile(
                key: const Key('switch-daylight-theme'),
                title: const Text('Daylight High-Contrast Paper Theme'),
                value: widget.daylightTheme,
                onChanged: widget.onToggleDaylight,
              ),
              SwitchListTile(
                key: const Key('switch-large-text'),
                title: const Text('Extra-Large Print (A+ 1.24x)'),
                value: widget.extraLargeText,
                onChanged: widget.onToggleLargeText,
              ),
              SwitchListTile(
                key: const Key('switch-sos-guard'),
                title: const Text('2-Step Accidental-Tap SOS Confirmation'),
                value: widget.sosConfirmGuard,
                onChanged: widget.onToggleSosGuard,
              ),
              SwitchListTile(
                key: const Key('switch-advanced-rf'),
                title: const Text('Show Advanced RF & Cryptographic Diagnostics'),
                value: widget.showAdvancedRf,
                onChanged: widget.onToggleAdvancedRf,
              ),
            ],
          ),
        ),
      ],
    );
  }
}
