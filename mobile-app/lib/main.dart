import 'package:flutter/material.dart';
import 'mesh_ffi_bridge.dart';

void main() {
  runApp(const CellFallApp());
}

class MeshContact {
  final String alias;
  final String destHex;
  final String x25519Hex;
  final String publicSubtitle;
  final String seniorSubtitle;
  final bool verified;
  final bool isOutOfTownSms;

  const MeshContact({
    required this.alias,
    required this.destHex,
    required this.x25519Hex,
    required this.publicSubtitle,
    required this.seniorSubtitle,
    required this.verified,
    this.isOutOfTownSms = false,
  });
}

class CellFallApp extends StatefulWidget {
  final CellFallMeshBridge? injectedBridge;
  const CellFallApp({super.key, this.injectedBridge});

  @override
  State<CellFallApp> createState() => _CellFallAppState();
}

class _CellFallAppState extends State<CellFallApp> {
  bool _seniorMode = false;
  bool _daylightTheme = false;
  bool _extraLargeText = false;
  bool _sosConfirmGuard = false;
  bool _showAdvancedRf = false;

  void _setSeniorMode(bool enabled) {
    setState(() {
      _seniorMode = enabled;
      _daylightTheme = enabled;
      _extraLargeText = enabled;
      _sosConfirmGuard = enabled;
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
        bridge: widget.injectedBridge,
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
  late final CellFallMeshBridge _bridge;
  int _tabIndex = 0;
  int _selectedContactIdx = 0;
  bool _showHelpConfirm = false;
  int _smsQuotaLeft = 3;
  String? _latestConfirmationBanner;
  final TextEditingController _msgCtrl = TextEditingController();

  final List<String> _messages = <String>[
    'USGS / Multnomah EM: Burnside & Morrison bridges closed. Water & medical triage open at Lincoln High.',
    'Maya Lin (Family — Verified): Cell service is out across town—let us know your status over CellFall™!',
  ];

  final List<String> _operatorLog = <String>[
    '[RF] BLE + 915 MHz SX1262 Relay linked (7% channel utilization, 3.34V LiFePO4).',
  ];

  final List<MeshContact> _contacts = const <MeshContact>[
    MeshContact(
      alias: 'Maya Lin (Family — Verified)',
      destHex: 'd69ed6b96ba800112233445566778899',
      x25519Hex:
          '4444444444444444444444444444444444444444444444444444444444444444',
      publicSubtitle: '3 hops • +4 dB SNR • Verified Phone Cert',
      seniorSubtitle: 'Connected via neighborhood radio',
      verified: true,
    ),
    MeshContact(
      alias: 'David Chen (Out-of-Area SMS)',
      destHex: 'bb22cc33dd44ee55ff66778899001122',
      x25519Hex:
          '6666666666666666666666666666666666666666666666666666666666666666',
      publicSubtitle: 'Starlink 2-Way GSM-7 SMS Relay • 3/hr quota',
      seniorSubtitle: 'Routes automatically via neighborhood satellite text',
      verified: true,
      isOutOfTownSms: true,
    ),
    MeshContact(
      alias: 'Dan (Neighbor — Apt 4B)',
      destHex: 'aa11bb22cc33dd44ee55ff6677889900',
      x25519Hex:
          '5555555555555555555555555555555555555555555555555555555555555555',
      publicSubtitle: '1 hop • -3 dB SNR • Unverified Nearby (QoS P2)',
      seniorSubtitle: 'New neighbor connection nearby',
      verified: false,
    ),
  ];

  final Map<String, bool> _readinessChecks = <String, bool>{
    'Offline Phone Attestation Certificates Synced': true,
    'Pocket / Home 915 MHz LoRa Relay Paired over BLE': true,
    '2-Second Physical "I\'m Okay" Relay Button Tested': true,
    'Offline Regional Vector Map Tiles Cached': true,
  };

  @override
  void initState() {
    super.initState();
    _bridge = widget.bridge ?? CellFallMeshBridge();
  }

  @override
  void dispose() {
    if (widget.bridge == null) {
      _bridge.dispose();
    }
    _msgCtrl.dispose();
    super.dispose();
  }

  void _broadcastTriage(String headline) {
    final summary =
        '✓✓ Broadcast Sent: "$headline" — Nearby nodes & contacts notified.';
    setState(() {
      _showHelpConfirm = false;
      _latestConfirmationBanner = summary;
      _messages.insert(0, summary);
    });
  }

  void _sendMessageText(String rawText) {
    final text = rawText.trim();
    if (text.isEmpty) return;
    final peer = _contacts[_selectedContactIdx];

    if (peer.isOutOfTownSms) {
      if (_smsQuotaLeft <= 0) return;
      setState(() {
        _smsQuotaLeft -= 1;
        _msgCtrl.clear();
        final summary =
            'To ${peer.alias}: "$text" — ✓✓ Relayed via Starlink SMS ($_smsQuotaLeft left this hour).';
        _latestConfirmationBanner = summary;
        _messages.insert(0, summary);
      });
      return;
    }

    final wireHex = _bridge.sealDirectMessage(
      recipientDestHex: peer.destHex,
      recipientX25519Hex: peer.x25519Hex,
      plaintext: text,
      qosLevel: peer.verified ? 1 : 2,
    );
    _msgCtrl.clear();
    final summary = widget.seniorMode
        ? 'To ${peer.alias}: "$text" — ✓ Saved on your home radio (arrives even if their phone is off).'
        : 'To ${peer.alias}: "$text" — ✓ Sealed (${wireHex.length ~/ 2}B Dual-X25519 AEAD + DTN custody).';
    setState(() {
      _latestConfirmationBanner = summary;
      _messages.insert(0, summary);
      _operatorLog.insert(
        0,
        '[TX -> ${peer.alias}] ${wireHex.length ~/ 2}B Dual-X25519 AEAD frame',
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    final appBarTitle = widget.seniorMode
        ? '${_bridge.localNode.brandUpper} // FAMILY RADIO'
        : '${_bridge.localNode.brandUpper} // EMERGENCY MESH';

    return Scaffold(
      appBar: AppBar(
        title: Text(appBarTitle),
        actions: <Widget>[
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
                widget.seniorMode
                    ? '✓ Connected to Neighborhood Radio — Working while cell towers are down'
                    : 'Connected • 20 Nearby Nodes • 7% Airtime • Starlink SMS Ready',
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
          _buildMessagingAndTriageTab(),
          _buildReadinessAndDiagnosticsTab(),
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

  Widget _buildMessagingAndTriageTab() {
    final activePeer = _contacts[_selectedContactIdx];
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
                    onPressed: () =>
                        _broadcastTriage('I am OKAY and safe at home.'),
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
                    onPressed: () =>
                        setState(() => _showHelpConfirm = !_showHelpConfirm),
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
                onPressed: () =>
                    _broadcastTriage('SAFE at current location'),
                icon: const Icon(Icons.check_circle_outline, size: 18),
                label: const Text("I'm Safe"),
              ),
              ElevatedButton.icon(
                key: const Key('btn-pub-medical'),
                onPressed: () {
                  if (widget.sosConfirmGuard) {
                    setState(() => _showHelpConfirm = true);
                  } else {
                    _broadcastTriage('URGENT MEDICAL SOS');
                  }
                },
                icon: const Icon(Icons.medical_services_outlined, size: 18),
                label: const Text('Medical SOS'),
              ),
              OutlinedButton.icon(
                key: const Key('btn-pub-hazard'),
                onPressed: () =>
                    _broadcastTriage('HAZARD / ROAD BLOCKED nearby'),
                icon: const Icon(Icons.warning_amber_rounded, size: 18),
                label: const Text('Hazard'),
              ),
              OutlinedButton.icon(
                key: const Key('btn-pub-shelter'),
                onPressed: () =>
                    _broadcastTriage('SHELTER / WATER OPEN here'),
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
                        'URGENT MEDICAL HELP NEEDED AT MY HOME'),
                    child: const Text('Send Urgent Medical Alert'),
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
        ...List<Widget>.generate(_contacts.length, (i) {
          final c = _contacts[i];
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
        if (!activePeer.verified)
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
              onPressed: () => _sendMessageText('I am safe at home.'),
            ),
            ActionChip(
              label: const Text('"Are you okay?"'),
              onPressed: () => _sendMessageText('Are you okay?'),
            ),
            ActionChip(
              label: const Text('🎤 Voice Memo'),
              onPressed: () => _sendMessageText(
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
                decoration: InputDecoration(
                  hintText: 'Message ${activePeer.alias}...',
                  border: const OutlineInputBorder(),
                ),
              ),
            ),
            const SizedBox(width: 8),
            SizedBox(
              height: 50,
              child: ElevatedButton(
                key: const Key('dm-send-btn'),
                onPressed: () => _sendMessageText(_msgCtrl.text),
                child: const Text('Send'),
              ),
            ),
          ],
        ),
        const SizedBox(height: 12),
        ..._messages.map(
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

  Widget _buildReadinessAndDiagnosticsTab() {
    return ListView(
      padding: const EdgeInsets.all(14),
      children: <Widget>[
        const Text(
          'Pre-Outage Readiness & Mesh Identity',
          style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16),
        ),
        const SizedBox(height: 8),
        ..._readinessChecks.entries.map(
          (entry) => CheckboxListTile(
            title: Text(entry.key),
            value: entry.value,
            onChanged: (val) =>
                setState(() => _readinessChecks[entry.key] = val ?? false),
          ),
        ),
        if (widget.showAdvancedRf) ...<Widget>[
          const Divider(),
          Card(
            child: ListTile(
              title: const Text('Node Cryptographic ID & 6-Word Seed'),
              subtitle: Text(
                'ID: ${_bridge.localNode.destinationId.substring(0, 14)}...\n'
                'Backup: ${_bridge.localNode.quickPhrase}\n'
                'Engine: ${_bridge.localNode.nativeRustBacked ? "Native Rust FFI" : "Dart Sim"}',
              ),
            ),
          ),
          ..._operatorLog.map((line) => Padding(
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
        SwitchListTile(
          key: const Key('switch-daylight-theme'),
          title: const Text('Daylight High-Contrast Paper Theme'),
          value: widget.daylightTheme,
          onChanged: widget.onToggleDaylight,
        ),
        SwitchListTile(
          key: const Key('switch-large-print'),
          title: const Text('Extra-Large Print (A+)'),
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
          title: const Text('Show Advanced RF & FFI Wire Diagnostics'),
          value: widget.showAdvancedRf,
          onChanged: widget.onToggleAdvancedRf,
        ),
      ],
    );
  }
}
