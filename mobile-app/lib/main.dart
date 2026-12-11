import 'package:flutter/material.dart';
import 'mesh_ffi_bridge.dart';

void main() {
  runApp(const CellFallApp());
}

class MeshContact {
  final String alias;
  final String destHex;
  final String x25519Hex;
  final String plainSubtitle;
  final bool verifiedFamily;
  final bool isOutOfTownSms;

  const MeshContact({
    required this.alias,
    required this.destHex,
    required this.x25519Hex,
    required this.plainSubtitle,
    required this.verifiedFamily,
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
  bool _nightMode = false;
  bool _extraLargeText = false;

  @override
  Widget build(BuildContext context) {
    final baseTheme = _nightMode
        ? ThemeData.dark().copyWith(
            scaffoldBackgroundColor: const Color(0xFF0B1017),
            colorScheme: const ColorScheme.dark(
              primary: Color(0xFF22C55E),
              secondary: Color(0xFF60A5FA),
              surface: Color(0xFF131C28),
            ),
          )
        : ThemeData.light().copyWith(
            scaffoldBackgroundColor: const Color(0xFFF6F4EF),
            colorScheme: const ColorScheme.light(
              primary: Color(0xFF0F764A),
              secondary: Color(0xFF1D4ED8),
              surface: Color(0xFFFFFFFF),
            ),
          );

    return MaterialApp(
      title: '$kBrandName Emergency Mesh',
      debugShowCheckedModeBanner: false,
      theme: baseTheme,
      builder: (context, child) {
        return MediaQuery(
          data: MediaQuery.of(context).copyWith(
            textScaler: TextScaler.linear(_extraLargeText ? 1.25 : 1.05),
          ),
          child: child ?? const SizedBox.shrink(),
        );
      },
      home: CellFallHomeScreen(
        bridge: widget.injectedBridge,
        nightMode: _nightMode,
        extraLargeText: _extraLargeText,
        onToggleNightMode: () => setState(() => _nightMode = !_nightMode),
        onToggleTextSize: () =>
            setState(() => _extraLargeText = !_extraLargeText),
      ),
    );
  }
}

class CellFallHomeScreen extends StatefulWidget {
  final CellFallMeshBridge? bridge;
  final bool nightMode;
  final bool extraLargeText;
  final VoidCallback onToggleNightMode;
  final VoidCallback onToggleTextSize;

  const CellFallHomeScreen({
    super.key,
    this.bridge,
    required this.nightMode,
    required this.extraLargeText,
    required this.onToggleNightMode,
    required this.onToggleTextSize,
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
    'Official Update: Burnside & Morrison bridges closed. Water & medical care open at Lincoln High.',
    'Sarah (Daughter): Mom, our cell service is out too—tap "I\'m Okay" whenever you see this!',
  ];

  final List<String> _operatorLog = <String>[
    '[OPERATOR] BLE + 915 MHz Home Radio connected (7% RF utilization, 3.34V LiFePO4).',
  ];

  final List<MeshContact> _contacts = const <MeshContact>[
    MeshContact(
      alias: 'Sarah (Daughter)',
      destHex: 'd69ed6b96ba800112233445566778899',
      x25519Hex:
          '4444444444444444444444444444444444444444444444444444444444444444',
      plainSubtitle: 'Connected via neighborhood radio',
      verifiedFamily: true,
    ),
    MeshContact(
      alias: 'David (Son — Out of Town)',
      destHex: 'bb22cc33dd44ee55ff66778899001122',
      x25519Hex:
          '6666666666666666666666666666666666666666666666666666666666666666',
      plainSubtitle: 'Routes automatically via neighborhood satellite text',
      verifiedFamily: true,
      isOutOfTownSms: true,
    ),
    MeshContact(
      alias: 'Dan (Neighbor — Apt 4B)',
      destHex: 'aa11bb22cc33dd44ee55ff6677889900',
      x25519Hex:
          '5555555555555555555555555555555555555555555555555555555555555555',
      plainSubtitle: 'New neighbor connection nearby',
      verifiedFamily: false,
    ),
  ];

  final Map<String, bool> _caregiverChecks = <String, bool>{
    'Family Contacts Pre-Verified Offline (Sarah & David)': true,
    'Kitchen Counter Box Paired over Bluetooth (Zero Wi-Fi Switching Needed)':
        true,
    '2-Second Physical "I\'m Okay" Button Enabled on Kitchen Box': true,
    'Offline Portland Neighborhood Map Cached': true,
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

  void _sendCheckIn(String plainMessage) {
    final summary =
        '✓✓ Sent: "$plainMessage" — Family & nearby radios notified.';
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
            'To ${peer.alias}: "$text" — ✓✓ Sent via satellite ($_smsQuotaLeft left this hour).';
        _latestConfirmationBanner = summary;
        _messages.insert(0, summary);
      });
      return;
    }

    final wireHex = _bridge.sealDirectMessage(
      recipientDestHex: peer.destHex,
      recipientX25519Hex: peer.x25519Hex,
      plaintext: text,
      qosLevel: peer.verifiedFamily ? 1 : 2,
    );
    _msgCtrl.clear();
    final summary =
        'To ${peer.alias}: "$text" — ✓ Saved on your home radio (arrives even if their phone is off).';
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
    return Scaffold(
      appBar: AppBar(
        title: Text('${_bridge.localNode.brandUpper} // FAMILY RADIO'),
        actions: <Widget>[
          TextButton(
            key: const Key('btn-text-scale'),
            onPressed: widget.onToggleTextSize,
            child: Text(widget.extraLargeText ? 'A- Print' : 'A+ Larger'),
          ),
          IconButton(
            key: const Key('btn-night-mode'),
            tooltip: 'Switch Day / Night Contrast',
            onPressed: widget.onToggleNightMode,
            icon: Icon(widget.nightMode ? Icons.wb_sunny : Icons.dark_mode),
          ),
        ],
        bottom: const PreferredSize(
          preferredSize: Size.fromHeight(28),
          child: Padding(
            padding: EdgeInsets.only(bottom: 8, left: 16, right: 16),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Text(
                '✓ Connected to Neighborhood Radio — Working while cell towers are down',
                style: TextStyle(fontSize: 13, fontWeight: FontWeight.w700),
              ),
            ),
          ),
        ),
      ),
      body: IndexedStack(
        index: _tabIndex,
        children: <Widget>[
          _buildSimpleFamilyView(),
          _buildCaregiverOperatorView(),
        ],
      ),
      bottomNavigationBar: BottomNavigationBar(
        currentIndex: _tabIndex,
        onTap: (i) => setState(() => _tabIndex = i),
        items: const <BottomNavigationBarItem>[
          BottomNavigationBarItem(
            icon: Icon(Icons.family_restroom),
            label: 'Family Check-In',
          ),
          BottomNavigationBarItem(
            icon: Icon(Icons.build_circle_outlined),
            label: 'Caregiver & Radio Info',
          ),
        ],
      ),
    );
  }

  Widget _buildSimpleFamilyView() {
    final activePeer = _contacts[_selectedContactIdx];
    return ListView(
      key: const Key('family-scroll-view'),
      padding: const EdgeInsets.all(14),
      children: <Widget>[
        Row(
          children: <Widget>[
            Expanded(
              child: SizedBox(
                height: 62,
                child: ElevatedButton.icon(
                  key: const Key('btn-im-okay'),
                  onPressed: () => _sendCheckIn('I am OKAY and safe at home.'),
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
        ),
        if (_latestConfirmationBanner != null) ...<Widget>[
          const SizedBox(height: 10),
          Card(
            key: const Key('above-fold-confirmation'),
            child: Padding(
              padding: const EdgeInsets.all(12),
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
                    'Please confirm (prevents accidental taps):',
                    style: TextStyle(fontWeight: FontWeight.bold),
                  ),
                  const SizedBox(height: 8),
                  ElevatedButton(
                    key: const Key('btn-confirm-medical'),
                    onPressed: () => _sendCheckIn(
                        'URGENT MEDICAL HELP NEEDED AT MY HOME'),
                    child: const Text('Send Urgent Medical Alert'),
                  ),
                  TextButton(
                    onPressed: () => setState(() => _showHelpConfirm = false),
                    child: const Text('Cancel (Pressed by Mistake)'),
                  ),
                ],
              ),
            ),
          ),
        ],
        const SizedBox(height: 14),
        const Text(
          'Tap Who You Want to Message:',
          style: TextStyle(fontWeight: FontWeight.bold),
        ),
        const SizedBox(height: 6),
        ...List<Widget>.generate(_contacts.length, (i) {
          final c = _contacts[i];
          final selected = i == _selectedContactIdx;
          return Card(
            shape: RoundedRectangleBorder(
              borderRadius: BorderRadius.circular(10),
              side: BorderSide(
                width: selected ? 2.5 : 1.0,
                color: selected
                    ? Theme.of(context).colorScheme.secondary
                    : Colors.grey.shade400,
              ),
            ),
            child: ListTile(
              onTap: () => setState(() => _selectedContactIdx = i),
              title: Text(
                c.alias,
                style: const TextStyle(fontWeight: FontWeight.bold),
              ),
              subtitle: Text(c.plainSubtitle),
              trailing: Chip(
                label: Text(
                  c.verifiedFamily ? '✓ Verified' : 'New Neighbor',
                  style: const TextStyle(fontSize: 12),
                ),
              ),
            ),
          );
        }),
        if (!activePeer.verifiedFamily)
          const Padding(
            padding: EdgeInsets.symmetric(vertical: 6),
            child: Text(
              'Note: Ask a personal question only the real neighbor would know before sharing spare keys.',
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
              label: const Text('🎤 Voice Note'),
              onPressed: () => _sendMessageText(
                  '[Voice Message — 5s]: I am safe at home, power is out.'),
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
              height: 52,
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
      ],
    );
  }

  Widget _buildCaregiverOperatorView() {
    return ListView(
      padding: const EdgeInsets.all(14),
      children: <Widget>[
        const Text(
          'Caregiver Pre-Setup & Radio Diagnostics',
          style: TextStyle(fontWeight: FontWeight.bold, fontSize: 16),
        ),
        const SizedBox(height: 8),
        Card(
          child: ListTile(
            title: const Text('Node Cryptographic ID & 6-Word Backup'),
            subtitle: Text(
              'ID: ${_bridge.localNode.destinationId.substring(0, 14)}...\n'
              'Backup: ${_bridge.localNode.quickPhrase}\n'
              'Engine: ${_bridge.localNode.nativeRustBacked ? "Native Rust FFI" : "Dart Sim"}',
            ),
          ),
        ),
        ..._caregiverChecks.entries.map(
          (entry) => CheckboxListTile(
            title: Text(entry.key),
            value: entry.value,
            onChanged: (val) =>
                setState(() => _caregiverChecks[entry.key] = val ?? false),
          ),
        ),
        const Divider(),
        ..._operatorLog.map((line) => Padding(
              padding: const EdgeInsets.symmetric(vertical: 3),
              child: Text(line, style: const TextStyle(fontSize: 12)),
            )),
      ],
    );
  }
}
