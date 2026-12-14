package com.yettibear.cellfall

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDeviceList
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.os.SystemClock
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.util.ArrayDeque
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Native Android Dual-Role BLE GATT (Central + Peripheral), Wi-Fi Direct (`WifiP2pManager`),
 * Persistent Foreground Service Coordinator, and Zero-Internet Captive-Portal Wi-Fi Binder
 * for CellFall™ (`com.yettibear.cellfall`).
 */
@SuppressLint("MissingPermission")
class CellFallTransportPlugin(
    private val activity: Activity,
    messenger: BinaryMessenger,
) : MethodChannel.MethodCallHandler, EventChannel.StreamHandler {

    companion object {
        const val METHOD_CHANNEL = "com.yettibear.cellfall/transport"
        const val EVENT_CHANNEL = "com.yettibear.cellfall/transport_events"
        const val PERMISSION_REQ_CODE = 0xCF11

        // Canonical UUIDs synchronized with `crates/mesh-core/src/lib.rs`
        val SERVICE_UUID: UUID = UUID.fromString("cf110001-9150-4e58-8e2e-ce11fa110001")
        val WRITE_CHAR_UUID: UUID = UUID.fromString("cf110002-9150-4e58-8e2e-ce11fa110001")
        val NOTIFY_CHAR_UUID: UUID = UUID.fromString("cf110003-9150-4e58-8e2e-ce11fa110001")
        val NODE_INFO_CHAR_UUID: UUID = UUID.fromString("cf110004-9150-4e58-8e2e-ce11fa110001")
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

        private const val CHUNK_MAGIC: Byte = 0xCF.toByte()
        private const val MAX_CONCURRENT_GATT_CLIENTS = 7
        private const val GATT_CONNECT_TIMEOUT_MS = 10_000L

        // Bounded BLE chunk reassembly limits (`F-05`)
        private const val MAX_WIRE_FRAME_BYTES = 1400
        private const val MAX_REASSEMBLY_BUFFERS_PER_PEER = 4
        private const val MAX_REASSEMBLY_BUFFERS_TOTAL = 64
        private const val MAX_REASSEMBLY_TOTAL_BYTES = 256 * 1024
        private const val REASSEMBLY_TTL_MS = 5_000L
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val methodChannel = MethodChannel(messenger, METHOD_CHANNEL)
    private val eventChannel = EventChannel(messenger, EVENT_CHANNEL)
    private var eventSink: EventChannel.EventSink? = null
    private var pendingPermResult: MethodChannel.Result? = null

    private val bluetoothManager =
        activity.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val bluetoothAdapter: BluetoothAdapter? get() = bluetoothManager?.adapter
    private var bleScanner: BluetoothLeScanner? = null
    private var bleAdvertiser: BluetoothLeAdvertiser? = null
    private var gattServer: BluetoothGattServer? = null
    private var localNodeSummaryUtf8: ByteArray = "CellFall™".toByteArray(Charsets.UTF_8)

    private val clientGatts = ConcurrentHashMap<String, BluetoothGatt>()
    private val gattConnectedPeers = ConcurrentHashMap.newKeySet<String>()
    private val peerMtus = ConcurrentHashMap<String, Int>()
    private val gattWriteQueues = ConcurrentHashMap<String, ArrayDeque<ByteArray>>()
    private val gattWriteBusy = ConcurrentHashMap<String, AtomicBoolean>()
    private val subscribedCentrals = ConcurrentHashMap.newKeySet<BluetoothDevice>()

    // Bounded per-(address, msgId) BLE chunk reassembly table (`F-05`)
    private data class ReassemblyBuf(
        val peerAddr: String,
        val total: Int,
        val createdAtMs: Long,
        var byteCount: Int,
        val parts: MutableMap<Int, ByteArray>,
    )
    private val reassemblyLock = Any()
    private val reassembly = HashMap<String, ReassemblyBuf>()
    private var reassemblyTotalBytes: Int = 0
    private var outboundChunkSeq: Int = 0

    // Wi-Fi Direct & Multicast / Captive Wi-Fi binding
    private val wifiManager =
        activity.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private var multicastLock: WifiManager.MulticastLock? = null
    private val wifiP2pManager =
        activity.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
    private var wifiP2pChannel: WifiP2pManager.Channel? = null
    private var wifiP2pReceiverRegistered = false

    private val connectivityManager =
        activity.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    private var captiveNetworkCallback: ConnectivityManager.NetworkCallback? = null

    private var bleRunning = false
    private var wifiDirectRunning = false

    init {
        methodChannel.setMethodCallHandler(this)
        eventChannel.setStreamHandler(this)
    }

    override fun onListen(arguments: Any?, events: EventChannel.EventSink?) {
        eventSink = events
    }

    override fun onCancel(arguments: Any?) {
        eventSink = null
    }

    private fun emitEvent(payload: Map<String, Any?>) {
        mainHandler.post {
            eventSink?.success(payload)
        }
    }

    private fun requiredPermissions(): List<String> {
        val perms = mutableListOf<String>()
        // Android <= 12 (API <= 32) requires ACCESS_FINE_LOCATION for BLE scan (<=30) & Wi-Fi P2P (<=32) (`F-07`).
        if (Build.VERSION.SDK_INT <= Build.VERSION_CODES.S_V2) {
            perms.add(Manifest.permission.ACCESS_FINE_LOCATION)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            perms.add(Manifest.permission.BLUETOOTH_SCAN)
            perms.add(Manifest.permission.BLUETOOTH_CONNECT)
            perms.add(Manifest.permission.BLUETOOTH_ADVERTISE)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms.add(Manifest.permission.NEARBY_WIFI_DEVICES)
        }
        return perms
    }

    private fun hasAllMeshPermissions(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return true
        return requiredPermissions().all { perm ->
            activity.checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED
        }
    }

    fun onRequestPermissionsResult(
        requestCode: Int,
        grantResults: IntArray,
    ): Boolean {
        if (requestCode != PERMISSION_REQ_CODE) return false
        val granted = grantResults.isNotEmpty() && grantResults.all {
            it == PackageManager.PERMISSION_GRANTED
        }
        pendingPermResult?.success(granted)
        pendingPermResult = null
        emitEvent(mapOf("type" to "permissions_updated", "granted" to granted))
        return true
    }

    private fun syncForegroundServiceState() {
        val shouldRun = bleRunning || wifiDirectRunning
        val intent = Intent(activity, MeshForegroundService::class.java).apply {
            action = if (shouldRun) {
                MeshForegroundService.ACTION_START
            } else {
                MeshForegroundService.ACTION_STOP
            }
            putExtra(
                MeshForegroundService.EXTRA_SUMMARY,
                String(localNodeSummaryUtf8, Charsets.UTF_8),
            )
        }
        try {
            if (shouldRun) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    activity.startForegroundService(intent)
                } else {
                    activity.startService(intent)
                }
            } else {
                activity.stopService(intent)
            }
        } catch (_: Exception) {
        }
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getStatus" -> {
                result.success(
                    mapOf(
                        "platform" to "android",
                        "sdkInt" to Build.VERSION.SDK_INT,
                        "permissionsGranted" to hasAllMeshPermissions(),
                        "bluetoothEnabled" to (bluetoothAdapter?.isEnabled == true),
                        "bleRunning" to bleRunning,
                        "blePeersConnected" to (gattConnectedPeers.size + subscribedCentrals.size),
                        "wifiDirectRunning" to wifiDirectRunning,
                    ),
                )
            }
            "requestPermissions" -> {
                if (hasAllMeshPermissions()) {
                    result.success(true)
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    pendingPermResult = result
                    val toRequest = requiredPermissions().toMutableList()
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                        activity.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
                        PackageManager.PERMISSION_GRANTED
                    ) {
                        toRequest.add(Manifest.permission.POST_NOTIFICATIONS)
                    }
                    activity.requestPermissions(
                        toRequest.toTypedArray(),
                        PERMISSION_REQ_CODE,
                    )
                } else {
                    result.success(true)
                }
            }
            "startBleMesh" -> {
                val summary = call.argument<String>("nodeSummary") ?: "CellFall™"
                localNodeSummaryUtf8 = summary.toByteArray(Charsets.UTF_8)
                val started = startBleMeshInternal()
                result.success(started)
            }
            "stopBleMesh" -> {
                stopBleMeshInternal()
                result.success(true)
            }
            "txBleFrame" -> {
                val wireHex = call.argument<String>("wireHex") ?: ""
                val raw = hexToBytes(wireHex)
                if (raw == null || raw.isEmpty() || raw.size > MAX_WIRE_FRAME_BYTES) {
                    result.success(0)
                } else {
                    val sentCount = broadcastBleBytes(raw)
                    result.success(sentCount)
                }
            }
            "startWifiDirect" -> {
                val ok = startWifiDirectInternal()
                result.success(ok)
            }
            "stopWifiDirect" -> {
                stopWifiDirectInternal()
                result.success(true)
            }
            "connectWifiDirectPeer" -> {
                val address = call.argument<String>("deviceAddress") ?: ""
                connectWifiDirectPeerInternal(address, result)
            }
            "bindCaptiveWifi" -> {
                val enable = call.argument<Boolean>("enable") ?: true
                bindCaptiveWifiInternal(enable)
                result.success(true)
            }
            else -> result.notImplemented()
        }
    }

    // -------------------------------------------------------------------------
    // 1. Dual-Role BLE GATT Mesh (Peripheral Server + Advertiser & Central Scanner)
    // -------------------------------------------------------------------------

    private fun startBleMeshInternal(): Boolean {
        if (!hasAllMeshPermissions()) return false
        val adapter = bluetoothAdapter ?: return false
        if (!adapter.isEnabled) return false

        acquireMulticastLock()
        if (bleRunning) return true

        // A. Open Peripheral GATT Server
        val server = bluetoothManager?.openGattServer(activity, gattServerCallback)
        if (server != null) {
            val service = BluetoothGattService(
                SERVICE_UUID,
                BluetoothGattService.SERVICE_TYPE_PRIMARY,
            )
            val writeChar = BluetoothGattCharacteristic(
                WRITE_CHAR_UUID,
                BluetoothGattCharacteristic.PROPERTY_WRITE or
                    BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
                BluetoothGattCharacteristic.PERMISSION_WRITE,
            )
            val notifyChar = BluetoothGattCharacteristic(
                NOTIFY_CHAR_UUID,
                BluetoothGattCharacteristic.PROPERTY_NOTIFY,
                BluetoothGattCharacteristic.PERMISSION_READ,
            )
            val cccd = BluetoothGattDescriptor(
                CCCD_UUID,
                BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE,
            )
            notifyChar.addDescriptor(cccd)

            val infoChar = BluetoothGattCharacteristic(
                NODE_INFO_CHAR_UUID,
                BluetoothGattCharacteristic.PROPERTY_READ,
                BluetoothGattCharacteristic.PERMISSION_READ,
            )

            service.addCharacteristic(writeChar)
            service.addCharacteristic(notifyChar)
            service.addCharacteristic(infoChar)
            server.addService(service)
            gattServer = server
        }

        // B. Start BLE Peripheral Advertising (if chipset supports peripheral mode)
        bleAdvertiser = adapter.bluetoothLeAdvertiser
        val advSettings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .setConnectable(true)
            .build()
        val advData = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceUuid(ParcelUuid(SERVICE_UUID))
            .build()
        try {
            bleAdvertiser?.startAdvertising(advSettings, advData, advertiseCallback)
        } catch (_: Exception) {
        }

        // C. Start Hardware ServiceUuid-Filtered BLE Central Scan (works with screen off)
        bleScanner = adapter.bluetoothLeScanner
        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(SERVICE_UUID))
            .build()
        val scanSettings = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_BALANCED)
            .build()
        try {
            bleScanner?.startScan(listOf(filter), scanSettings, scanCallback)
        } catch (_: Exception) {
        }

        bleRunning = true
        syncForegroundServiceState()
        emitEvent(
            mapOf(
                "type" to "ble_state",
                "running" to true,
                "peers" to (gattConnectedPeers.size + subscribedCentrals.size),
            ),
        )
        return true
    }

    private fun stopBleMeshInternal() {
        try {
            bleScanner?.stopScan(scanCallback)
        } catch (_: Exception) {
        }
        try {
            bleAdvertiser?.stopAdvertising(advertiseCallback)
        } catch (_: Exception) {
        }
        for (gatt in clientGatts.values) {
            try {
                gatt.disconnect()
                gatt.close()
            } catch (_: Exception) {
            }
        }
        clientGatts.clear()
        gattConnectedPeers.clear()
        peerMtus.clear()
        gattWriteQueues.clear()
        gattWriteBusy.clear()
        subscribedCentrals.clear()
        synchronized(reassemblyLock) {
            reassembly.clear()
            reassemblyTotalBytes = 0
        }
        try {
            gattServer?.close()
        } catch (_: Exception) {
        }
        gattServer = null
        bleRunning = false
        syncForegroundServiceState()
        emitEvent(mapOf("type" to "ble_state", "running" to false, "peers" to 0))
    }

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
            emitEvent(mapOf("type" to "ble_advertising", "active" to true))
        }

        override fun onStartFailure(errorCode: Int) {
            emitEvent(
                mapOf(
                    "type" to "ble_advertising",
                    "active" to false,
                    "errorCode" to errorCode,
                ),
            )
        }
    }

    private fun evictHalfOpenGattIfTimedOut(addr: String, expectedGatt: BluetoothGatt) {
        if (!gattConnectedPeers.contains(addr) && clientGatts.remove(addr, expectedGatt)) {
            peerMtus.remove(addr)
            gattWriteQueues.remove(addr)
            gattWriteBusy.remove(addr)
            try {
                expectedGatt.disconnect()
                expectedGatt.close()
            } catch (_: Exception) {
            }
        }
    }

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val device = result.device ?: return
            val addr = device.address ?: return
            if (clientGatts.containsKey(addr)) return
            if (clientGatts.size >= MAX_CONCURRENT_GATT_CLIENTS) return

            try {
                val gatt = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    device.connectGatt(activity, false, gattClientCallback, BluetoothDevice.TRANSPORT_LE)
                } else {
                    device.connectGatt(activity, false, gattClientCallback)
                }
                if (gatt != null) {
                    if (clientGatts.putIfAbsent(addr, gatt) != null) {
                        try {
                            gatt.close()
                        } catch (_: Exception) {
                        }
                        return
                    }
                    // Evict unresponsive half-open GATT connections after 10s so 7 zombie advertisers cannot exhaust L2CAP (`F-10`).
                    mainHandler.postDelayed(
                        { evictHalfOpenGattIfTimedOut(addr, gatt) },
                        GATT_CONNECT_TIMEOUT_MS,
                    )
                    emitEvent(
                        mapOf(
                            "type" to "ble_peer_discovered",
                            "address" to addr,
                            "rssi" to result.rssi,
                        ),
                    )
                }
            } catch (_: Exception) {
            }
        }
    }

    private val gattClientCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
            val addr = gatt.device.address
            if (newState == BluetoothProfile.STATE_CONNECTED && status == BluetoothGatt.GATT_SUCCESS) {
                gattConnectedPeers.add(addr)
                peerMtus[addr] = 23
                gatt.requestMtu(512)
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED || status != BluetoothGatt.GATT_SUCCESS) {
                gattConnectedPeers.remove(addr)
                clientGatts.remove(addr)
                peerMtus.remove(addr)
                gattWriteQueues.remove(addr)
                gattWriteBusy.remove(addr)
                try {
                    gatt.close()
                } catch (_: Exception) {
                }
                emitEvent(
                    mapOf(
                        "type" to "ble_peer_disconnected",
                        "address" to addr,
                        "peers" to (gattConnectedPeers.size + subscribedCentrals.size),
                    ),
                )
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                peerMtus[gatt.device.address] = mtu
            }
            gatt.discoverServices()
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) return
            val svc = gatt.getService(SERVICE_UUID) ?: return
            val notifyChar = svc.getCharacteristic(NOTIFY_CHAR_UUID)
            if (notifyChar != null) {
                gatt.setCharacteristicNotification(notifyChar, true)
                val cccd = notifyChar.getDescriptor(CCCD_UUID)
                if (cccd != null) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        gatt.writeDescriptor(
                            cccd,
                            BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE,
                        )
                    } else {
                        @Suppress("DEPRECATION")
                        run {
                            cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                            gatt.writeDescriptor(cccd)
                        }
                    }
                }
            }
            emitEvent(
                mapOf(
                    "type" to "ble_peer_connected",
                    "address" to gatt.device.address,
                    "mtu" to (peerMtus[gatt.device.address] ?: 23),
                    "peers" to (gattConnectedPeers.size + subscribedCentrals.size),
                ),
            )
        }

        override fun onCharacteristicWrite(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            drainNextClientChunk(gatt.device.address, gatt)
        }

        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            if (characteristic.uuid == NOTIFY_CHAR_UUID) {
                handleInboundBleChunk(gatt.device.address, value)
            }
        }

        @Deprecated("Legacy API < 33 callback")
        override fun onCharacteristicChanged(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
        ) {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU &&
                characteristic.uuid == NOTIFY_CHAR_UUID
            ) {
                @Suppress("DEPRECATION")
                val bytes = characteristic.value ?: return
                handleInboundBleChunk(gatt.device.address, bytes)
            }
        }
    }

    private val gattServerCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                subscribedCentrals.remove(device)
                peerMtus.remove(device.address)
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            peerMtus[device.address] = mtu
        }

        override fun onCharacteristicReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            characteristic: BluetoothGattCharacteristic,
        ) {
            val server = gattServer ?: return
            if (characteristic.uuid == NODE_INFO_CHAR_UUID) {
                val slice = if (offset < localNodeSummaryUtf8.size) {
                    localNodeSummaryUtf8.copyOfRange(offset, localNodeSummaryUtf8.size)
                } else {
                    ByteArray(0)
                }
                server.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, slice)
            } else {
                server.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, 0, null)
            }
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            if (descriptor.uuid == CCCD_UUID) {
                subscribedCentrals.add(device)
                emitEvent(
                    mapOf(
                        "type" to "ble_peer_connected",
                        "address" to device.address,
                        "mtu" to (peerMtus[device.address] ?: 23),
                        "peers" to (gattConnectedPeers.size + subscribedCentrals.size),
                    ),
                )
            }
            if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
            }
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?,
        ) {
            if (characteristic.uuid == WRITE_CHAR_UUID && value != null) {
                handleInboundBleChunk(device.address, value)
            }
            if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
            }
        }
    }

    private fun chunkWireFrame(wireBytes: ByteArray, mtu: Int): List<ByteArray> {
        val maxAttPayload = (mtu - 3).coerceAtLeast(20)
        val dataPerChunk = (maxAttPayload - 4).coerceAtLeast(16)
        outboundChunkSeq = (outboundChunkSeq + 1) and 0xFF
        val msgId = outboundChunkSeq.toByte()
        val total = ((wireBytes.size + dataPerChunk - 1) / dataPerChunk).coerceAtLeast(1)
        val chunks = ArrayList<ByteArray>(total)
        var offset = 0
        var idx = 0
        while (offset < wireBytes.size) {
            val end = (offset + dataPerChunk).coerceAtMost(wireBytes.size)
            val chunkLen = end - offset
            val pkt = ByteArray(4 + chunkLen)
            pkt[0] = CHUNK_MAGIC
            pkt[1] = msgId
            pkt[2] = idx.toByte()
            pkt[3] = total.toByte()
            System.arraycopy(wireBytes, offset, pkt, 4, chunkLen)
            chunks.add(pkt)
            offset = end
            idx += 1
        }
        return chunks
    }

    private fun pruneExpiredReassemblyLocked(nowMs: Long) {
        val it = reassembly.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if (nowMs - entry.value.createdAtMs > REASSEMBLY_TTL_MS) {
                reassemblyTotalBytes = (reassemblyTotalBytes - entry.value.byteCount).coerceAtLeast(0)
                it.remove()
            }
        }
    }

    private fun handleInboundBleChunk(peerAddr: String, pkt: ByteArray) {
        if (pkt.isEmpty() || pkt.size > MAX_WIRE_FRAME_BYTES + 4) return

        // Unchunked raw frame fallback if a bare-metal peripheral writes directly without 0xCF prefix
        if (pkt[0] != CHUNK_MAGIC || pkt.size < 5) {
            if (pkt.size <= MAX_WIRE_FRAME_BYTES) {
                emitEvent(
                    mapOf(
                        "type" to "rx_wire_frame",
                        "transport" to "ble",
                        "peerAddress" to peerAddr,
                        "wireHex" to bytesToHex(pkt),
                    ),
                )
            }
            return
        }

        val msgId = pkt[1].toInt() and 0xFF
        val idx = pkt[2].toInt() and 0xFF
        val total = pkt[3].toInt() and 0xFF
        if (total <= 0 || total > 64 || idx >= total) return
        val slice = pkt.copyOfRange(4, pkt.size)
        if (slice.size > MAX_WIRE_FRAME_BYTES) return

        if (total == 1) {
            emitEvent(
                mapOf(
                    "type" to "rx_wire_frame",
                    "transport" to "ble",
                    "peerAddress" to peerAddr,
                    "wireHex" to bytesToHex(slice),
                ),
            )
            return
        }

        val nowMs = SystemClock.elapsedRealtime()
        val key = "$peerAddr#$msgId"
        var completedBytes: ByteArray? = null

        synchronized(reassemblyLock) {
            pruneExpiredReassemblyLocked(nowMs)
            var buf = reassembly[key]
            if (buf == null) {
                if (reassembly.size >= MAX_REASSEMBLY_BUFFERS_TOTAL) return
                val peerActive = reassembly.values.count { it.peerAddr == peerAddr }
                if (peerActive >= MAX_REASSEMBLY_BUFFERS_PER_PEER) return
                buf = ReassemblyBuf(peerAddr, total, nowMs, 0, HashMap())
                reassembly[key] = buf
            } else if (buf.total != total) {
                reassemblyTotalBytes = (reassemblyTotalBytes - buf.byteCount).coerceAtLeast(0)
                reassembly.remove(key)
                return
            }

            val existingPart = buf.parts[idx]
            val deltaBytes = slice.size - (existingPart?.size ?: 0)
            if (buf.byteCount + deltaBytes > MAX_WIRE_FRAME_BYTES ||
                reassemblyTotalBytes + deltaBytes > MAX_REASSEMBLY_TOTAL_BYTES
            ) {
                reassemblyTotalBytes = (reassemblyTotalBytes - buf.byteCount).coerceAtLeast(0)
                reassembly.remove(key)
                return
            }

            buf.parts[idx] = slice
            buf.byteCount += deltaBytes
            reassemblyTotalBytes += deltaBytes

            if (buf.parts.size == total) {
                reassemblyTotalBytes = (reassemblyTotalBytes - buf.byteCount).coerceAtLeast(0)
                reassembly.remove(key)
                val out = ByteArrayOutputStream(buf.byteCount)
                for (i in 0 until total) {
                    val part = buf.parts[i] ?: return
                    out.write(part)
                }
                completedBytes = out.toByteArray()
            }
        }

        val fullFrame = completedBytes ?: return
        emitEvent(
            mapOf(
                "type" to "rx_wire_frame",
                "transport" to "ble",
                "peerAddress" to peerAddr,
                "wireHex" to bytesToHex(fullFrame),
            ),
        )
    }

    private fun broadcastBleBytes(wireBytes: ByteArray): Int {
        var targets = 0

        // 1. Write to connected BLE GATT servers (we are Central) with AtomicBoolean serialization (`F-04`)
        for ((addr, gatt) in clientGatts) {
            if (!gattConnectedPeers.contains(addr)) continue
            val svc = gatt.getService(SERVICE_UUID) ?: continue
            val writeChar = svc.getCharacteristic(WRITE_CHAR_UUID) ?: continue
            val mtu = peerMtus[addr] ?: 23
            val chunks = chunkWireFrame(wireBytes, mtu)
            val queue = gattWriteQueues.getOrPut(addr) { ArrayDeque() }
            synchronized(queue) {
                // Bound per-peer TX queue to 128 chunks to prevent memory buildup on stalled links
                while (queue.size + chunks.size > 128 && queue.isNotEmpty()) {
                    queue.pollFirst()
                }
                for (c in chunks) queue.addLast(c)
            }
            val busy = gattWriteBusy.getOrPut(addr) { AtomicBoolean(false) }
            if (busy.compareAndSet(false, true)) {
                drainNextClientChunk(addr, gatt, writeChar)
            }
            targets += 1
        }

        // 2. Notify subscribed BLE Centrals (we are Peripheral)
        val server = gattServer
        val notifyChar = server?.getService(SERVICE_UUID)?.getCharacteristic(NOTIFY_CHAR_UUID)
        if (server != null && notifyChar != null) {
            for (device in subscribedCentrals) {
                val mtu = peerMtus[device.address] ?: 23
                val chunks = chunkWireFrame(wireBytes, mtu)
                for (chunk in chunks) {
                    try {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            server.notifyCharacteristicChanged(device, notifyChar, false, chunk)
                        } else {
                            @Suppress("DEPRECATION")
                            run {
                                notifyChar.value = chunk
                                server.notifyCharacteristicChanged(device, notifyChar, false)
                            }
                        }
                    } catch (_: Exception) {
                    }
                }
                targets += 1
            }
        }
        return targets
    }

    private fun releaseBusyAndRescheduleIfNonEmpty(
        addr: String,
        gatt: BluetoothGatt,
        explicitChar: BluetoothGattCharacteristic?,
    ) {
        val busy = gattWriteBusy[addr] ?: return
        busy.set(false)
        val queue = gattWriteQueues[addr] ?: return
        val hasMore = synchronized(queue) { queue.isNotEmpty() }
        if (hasMore && busy.compareAndSet(false, true)) {
            mainHandler.post { drainNextClientChunk(addr, gatt, explicitChar) }
        }
    }

    private fun drainNextClientChunk(
        addr: String,
        gatt: BluetoothGatt,
        explicitChar: BluetoothGattCharacteristic? = null,
    ) {
        val queue = gattWriteQueues[addr]
        val nextChunk = if (queue != null) {
            synchronized(queue) { queue.pollFirst() }
        } else {
            null
        }
        if (nextChunk == null) {
            releaseBusyAndRescheduleIfNonEmpty(addr, gatt, explicitChar)
            return
        }
        val ch = explicitChar ?: gatt.getService(SERVICE_UUID)?.getCharacteristic(WRITE_CHAR_UUID)
        if (ch == null) {
            gattWriteBusy[addr]?.set(false)
            return
        }
        try {
            val initiated = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                gatt.writeCharacteristic(
                    ch,
                    nextChunk,
                    BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE,
                ) == BluetoothStatusCodes.SUCCESS
            } else {
                @Suppress("DEPRECATION")
                run {
                    ch.writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE
                    ch.value = nextChunk
                    gatt.writeCharacteristic(ch)
                }
            }
            if (!initiated) {
                // Radio stack returned busy — clear busy flag and retry remaining queue after 25ms (`F-04`)!
                gattWriteBusy[addr]?.set(false)
                mainHandler.postDelayed(
                    {
                        val busy = gattWriteBusy[addr]
                        if (busy != null && busy.compareAndSet(false, true)) {
                            drainNextClientChunk(addr, gatt, ch)
                        }
                    },
                    25L,
                )
            }
        } catch (_: Exception) {
            gattWriteBusy[addr]?.set(false)
        }
    }

    // -------------------------------------------------------------------------
    // 2. Android Wi-Fi Direct (`WifiP2pManager`) & Multicast Lock
    // -------------------------------------------------------------------------

    private fun acquireMulticastLock() {
        if (multicastLock?.isHeld == true) return
        val lock = wifiManager?.createMulticastLock("cellfall_mesh_udp_lock")
        lock?.setReferenceCounted(false)
        try {
            lock?.acquire()
            multicastLock = lock
        } catch (_: Exception) {
        }
    }

    private fun releaseMulticastLock() {
        try {
            if (multicastLock?.isHeld == true) {
                multicastLock?.release()
            }
        } catch (_: Exception) {
        }
        multicastLock = null
    }

    private val wifiP2pReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            val action = intent?.action ?: return
            val mgr = wifiP2pManager ?: return
            val ch = wifiP2pChannel ?: return

            when (action) {
                WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> {
                    mgr.requestPeers(ch) { peerList: WifiP2pDeviceList? ->
                        val items = peerList?.deviceList?.map { d ->
                            mapOf(
                                "deviceName" to (d.deviceName ?: "Neighbor Phone"),
                                "deviceAddress" to (d.deviceAddress ?: ""),
                                "status" to d.status,
                            )
                        } ?: emptyList()
                        emitEvent(mapOf("type" to "wifi_p2p_peers", "peers" to items))
                    }
                }
                WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> {
                    mgr.requestConnectionInfo(ch) { info: WifiP2pInfo? ->
                        if (info != null && info.groupFormed) {
                            emitEvent(
                                mapOf(
                                    "type" to "wifi_p2p_connected",
                                    "groupFormed" to true,
                                    "isGroupOwner" to info.isGroupOwner,
                                    "groupOwnerIp" to (info.groupOwnerAddress?.hostAddress ?: "192.168.49.1"),
                                ),
                            )
                        }
                    }
                }
            }
        }
    }

    private fun startWifiDirectInternal(): Boolean {
        val mgr = wifiP2pManager ?: return false
        acquireMulticastLock()
        if (wifiP2pChannel == null) {
            wifiP2pChannel = mgr.initialize(activity, Looper.getMainLooper(), null)
        }
        val ch = wifiP2pChannel ?: return false

        if (!wifiP2pReceiverRegistered) {
            val filter = IntentFilter().apply {
                addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
                addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
                addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                // RECEIVER_NOT_EXPORTED blocks untrusted local apps from spoofing Wi-Fi P2P intents (`F-11`)!
                activity.registerReceiver(wifiP2pReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                activity.registerReceiver(wifiP2pReceiver, filter)
            }
            wifiP2pReceiverRegistered = true
        }

        mgr.discoverPeers(
            ch,
            object : WifiP2pManager.ActionListener {
                override fun onSuccess() {
                    wifiDirectRunning = true
                    syncForegroundServiceState()
                    emitEvent(mapOf("type" to "wifi_p2p_state", "running" to true))
                }

                override fun onFailure(reason: Int) {
                    emitEvent(
                        mapOf(
                            "type" to "wifi_p2p_state",
                            "running" to false,
                            "reason" to reason,
                        ),
                    )
                }
            },
        )
        return true
    }

    private fun connectWifiDirectPeerInternal(address: String, result: MethodChannel.Result) {
        val mgr = wifiP2pManager
        val ch = wifiP2pChannel
        if (mgr == null || ch == null || address.isBlank()) {
            result.success(false)
            return
        }
        val cfg = WifiP2pConfig().apply {
            deviceAddress = address
        }
        mgr.connect(
            ch,
            cfg,
            object : WifiP2pManager.ActionListener {
                override fun onSuccess() {
                    result.success(true)
                }

                override fun onFailure(reason: Int) {
                    result.success(false)
                }
            },
        )
    }

    private fun stopWifiDirectInternal() {
        val mgr = wifiP2pManager
        val ch = wifiP2pChannel
        if (mgr != null && ch != null) {
            try {
                mgr.stopPeerDiscovery(ch, null)
                mgr.removeGroup(ch, null)
            } catch (_: Exception) {
            }
        }
        if (wifiP2pReceiverRegistered) {
            try {
                activity.unregisterReceiver(wifiP2pReceiver)
            } catch (_: Exception) {
            }
            wifiP2pReceiverRegistered = false
        }
        wifiDirectRunning = false
        syncForegroundServiceState()
        emitEvent(mapOf("type" to "wifi_p2p_state", "running" to false))
    }

    // -------------------------------------------------------------------------
    // 3. Android 10+ Zero-Internet Captive-Portal Wi-Fi Binder (`192.168.4.1`)
    // -------------------------------------------------------------------------

    private fun bindCaptiveWifiInternal(enable: Boolean) {
        val cm = connectivityManager ?: return
        if (!enable) {
            captiveNetworkCallback?.let { cb ->
                try {
                    cm.unregisterNetworkCallback(cb)
                } catch (_: Exception) {
                }
            }
            captiveNetworkCallback = null
            cm.bindProcessToNetwork(null)
            emitEvent(mapOf("type" to "captive_wifi_bound", "bound" to false))
            return
        }

        if (captiveNetworkCallback != null) return

        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                cm.bindProcessToNetwork(network)
                acquireMulticastLock()
                emitEvent(mapOf("type" to "captive_wifi_bound", "bound" to true))
            }

            override fun onLost(network: Network) {
                cm.bindProcessToNetwork(null)
                emitEvent(mapOf("type" to "captive_wifi_bound", "bound" to false))
            }
        }
        captiveNetworkCallback = cb
        try {
            cm.requestNetwork(req, cb)
        } catch (_: Exception) {
        }
    }

    fun shutdown() {
        stopBleMeshInternal()
        stopWifiDirectInternal()
        bindCaptiveWifiInternal(false)
        releaseMulticastLock()
        methodChannel.setMethodCallHandler(null)
        eventChannel.setStreamHandler(null)
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val hexChars = "0123456789abcdef"
        val sb = StringBuilder(bytes.size * 2)
        for (b in bytes) {
            val v = b.toInt() and 0xFF
            sb.append(hexChars[v ushr 4])
            sb.append(hexChars[v and 0x0F])
        }
        return sb.toString()
    }

    private fun hexToBytes(hex: String): ByteArray? {
        if (hex.length % 2 != 0) return null
        val out = ByteArray(hex.length / 2)
        var i = 0
        while (i < hex.length) {
            val hi = Character.digit(hex[i], 16)
            val lo = Character.digit(hex[i + 1], 16)
            if (hi == -1 || lo == -1) return null
            out[i / 2] = ((hi shl 4) or lo).toByte()
            i += 2
        }
        return out
    }
}
