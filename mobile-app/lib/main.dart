import 'package:flutter/material.dart';
import 'mesh_ffi_bridge.dart';

void main() {
  runApp(const CellFallApp());
}

class MeshContact {
  final String alias;
  final String destHex;
  final String x25519Hex;
  final int hops;
  final String transportLabel;
  final bool verifiedAttested;

  const MeshContact({
    required this.alias,
    required this.destHex,
    required this.x25519Hex,
    required this.hops,
    required this.transportLabel,
    required this.verifiedAttested,
  });
}

class CellFallApp extends StatelessWidget {
  final CellFallMeshBridge? injectedBridge;
  const CellFallApp({super.key, this.injectedBridge});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: '$kBrandName Emergency Mesh',
      debugShowCheckedModeBanner: false,
      theme: ThemeData.dark().copyWith(
        scaffoldBackgroundColor: const Color(0xFF070A0E),
        colorScheme: const ColorScheme.dark(
          primary: Color(0xFF19C37D),
          secondary: Color(0xFF38BDF8),
          surface: Color(0xFF10161F),
        ),
      ),
      home: CellFallHomeScreen(bridge: injectedBridge),
    );
  }
}

class CellFallHomeScreen extends StatefulWidget {
  final CellFallMeshBridge? bridge;
  const CellFallHomeScreen({super.key, this.bridge});

  @override
  State<CellFallHomeScreen> createState() => _CellFallHomeScreenState();
}

class _CellFallHomeScreenState extends State<CellFallHomeScreen> {
  late final CellFallMeshBridge _bridge;
  int _tabIndex = 0;
  final TextEditingController _msgCtrl = TextEditingController();
  final List<String> _log = <String>[
    '[SYSTEM] BLE Peripheral + 915 MHz RAK4631 Companion GATT active (7% RF airtime).',
    '[BULLETIN] USGS M6.8 Crustal Quake — Lincoln High triage & water shelter OPEN.',
  ];

  final List<MeshContact> _contacts = const <MeshContact>[
    MeshContact(
      alias: 'Mom (SE Laurelhurst)',
      destHex: 'd69ed6b96ba800112233445566778899',
      x25519Hex:
          '4444444444444444444444444444444444444444444444444444444444444444',
      hops: 3,
      transportLabel: '915 MHz LoRa SF9',
      verifiedAttested: true,
    ),
    MeshContact(
      alias: 'Neighbor Dan (Apt 4B)',
      destHex: 'aa11bb22cc33dd44ee55ff6677889900',
      x25519Hex:
          '5555555555555555555555555555555555555555555555555555555555555555',
      hops: 1,
      transportLabel: 'Direct Phone BLE',
      verifiedAttested: false,
    ),
  ];

  final Map<String, bool> _readinessChecks = <String, bool>{
    'Offline Phone Attestation Cert Cached (+1-503-555-0142)': true,
    'Regional Offline Vector Map Tiles Downloaded (Portland Metro)': true,
    'Companion 915 MHz RAK4631 / Heltec V3 BLE Paired': true,
    '6-Word Emergency Recovery Phrase Written on Paper': false,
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

  void _broadcastSos(String statusLabel) {
    setState(() {
      _log.insert(
        0,
        '[P0 SOS] Broadcast "$statusLabel" across BLE + 915 MHz LoRa (QoS P0 Reserved Queue)',
      );
    });
  }

  void _sendEncryptedDm() {
    final text = _msgCtrl.text.trim();
    if (text.isEmpty) return;
    final peer = _contacts.first;
    final wireHex = _bridge.sealDirectMessage(
      recipientDestHex: peer.destHex,
      recipientX25519Hex: peer.x25519Hex,
      plaintext: text,
      qosLevel: peer.verifiedAttested ? 1 : 2,
    );
    _msgCtrl.clear();
    setState(() {
      _log.insert(
        0,
        '[TX -> ${peer.alias}] "$text" (${wireHex.length ~/ 2}B Dual-X25519 frame)',
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        backgroundColor: const Color(0xFF0B1017),
        title: Text('${_bridge.localNode.brandUpper} // OFF-GRID MESH'),
        bottom: PreferredSize(
          preferredSize: const Size.fromHeight(26),
          child: Padding(
            padding: const EdgeInsets.only(bottom: 8, left: 16, right: 16),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Text(
                'ID: ${_bridge.localNode.destinationId.substring(0, 14)}... • '
                '${_bridge.localNode.nativeRustBacked ? "Rust FFI Active" : "Dart Sim Mode"} • '
                'BLE + 915 MHz LoRa',
                style: const TextStyle(fontSize: 12, color: Color(0xFF6DF0B5)),
              ),
            ),
          ),
        ),
      ),
      body: IndexedStack(
        index: _tabIndex,
        children: <Widget>[
          _buildMeshTab(),
          _buildReadinessTab(),
        ],
      ),
      bottomNavigationBar: BottomNavigationBar(
        currentIndex: _tabIndex,
        onTap: (i) => setState(() => _tabIndex = i),
        backgroundColor: const Color(0xFF0B1017),
        items: const <BottomNavigationBarItem>[
          BottomNavigationBarItem(
            icon: Icon(Icons.cell_tower),
            label: 'Emergency Mesh',
          ),
          BottomNavigationBarItem(
            icon: Icon(Icons.verified_user_outlined),
            label: 'Outage Readiness',
          ),
        ],
      ),
    );
  }

  Widget _buildMeshTab() {
    return Padding(
      padding: const EdgeInsets.all(14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              ElevatedButton(
                onPressed: () => _broadcastSos('I AM SAFE'),
                child: const Text('I AM SAFE'),
              ),
              ElevatedButton(
                onPressed: () => _broadcastSos('NEED MEDICAL'),
                child: const Text('NEED MEDICAL'),
              ),
              ElevatedButton(
                onPressed: () => _broadcastSos('HAZARD / BLOCKED'),
                child: const Text('HAZARD / BLOCKED'),
              ),
            ],
          ),
          const SizedBox(height: 12),
          SizedBox(
            height: 125,
            child: ListView.builder(
              itemCount: _contacts.length,
              itemBuilder: (context, i) {
                final c = _contacts[i];
                return Card(
                  color: const Color(0xFF10161F),
                  child: ListTile(
                    dense: true,
                    title: Text(c.alias),
                    subtitle: Text('${c.hops} hop(s) • ${c.transportLabel}'),
                    trailing: Chip(
                      label: Text(
                        c.verifiedAttested ? 'VERIFIED CERT' : 'UNVERIFIED',
                        style: const TextStyle(fontSize: 11),
                      ),
                    ),
                  ),
                );
              },
            ),
          ),
          const SizedBox(height: 8),
          Expanded(
            child: Container(
              padding: const EdgeInsets.all(10),
              decoration: BoxDecoration(
                color: const Color(0xFF0B1017),
                borderRadius: BorderRadius.circular(8),
              ),
              child: ListView.builder(
                itemCount: _log.length,
                itemBuilder: (context, idx) => Padding(
                  padding: const EdgeInsets.symmetric(vertical: 4),
                  child: Text(_log[idx], style: const TextStyle(fontSize: 13)),
                ),
              ),
            ),
          ),
          const SizedBox(height: 8),
          Row(
            children: <Widget>[
              Expanded(
                child: TextField(
                  key: const Key('dm-input'),
                  controller: _msgCtrl,
                  decoration: const InputDecoration(
                    hintText: 'Send Dual-X25519 E2EE check-in...',
                    border: OutlineInputBorder(),
                    isDense: true,
                  ),
                ),
              ),
              const SizedBox(width: 8),
              ElevatedButton(
                key: const Key('dm-send-btn'),
                onPressed: _sendEncryptedDm,
                child: const Text('Seal & Send'),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Widget _buildReadinessTab() {
    return ListView(
      padding: const EdgeInsets.all(14),
      children: <Widget>[
        Card(
          color: const Color(0xFF10161F),
          child: ListTile(
            title: const Text('6-Word Offline Recovery Seed'),
            subtitle: Text(_bridge.localNode.quickPhrase),
          ),
        ),
        const SizedBox(height: 10),
        ..._readinessChecks.entries.map(
          (entry) => CheckboxListTile(
            title: Text(entry.key),
            value: entry.value,
            onChanged: (val) =>
                setState(() => _readinessChecks[entry.key] = val ?? false),
          ),
        ),
      ],
    );
  }
}
