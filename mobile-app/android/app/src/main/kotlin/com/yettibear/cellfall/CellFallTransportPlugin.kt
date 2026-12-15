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
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.net.wifi.WifiNetworkSpecifier
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pDeviceList
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.EventChannel
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.KeyStore
import java.security.ProviderException
import java.util.ArrayDeque
import java.util.LinkedHashMap
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Native Android Process-Scoped Dual-Role BLE GATT (Central + Peripheral), Wi-Fi Direct (`WifiP2pManager`),
 * Hardware-Backed `AndroidKeyStore` (StrongBox / TEE) Identity Seed Vault, Persistent Foreground Service Coordinator,
 * and Scoped Captive-Portal Wi-Fi Binder for CellFall™ (`com.yettibear.cellfall`).
 */
@SuppressLint("MissingPermission")
class CellFallTransportPlugin private constructor(
    private val appContext: Context,
) : MethodChannel.MethodCallHandler, EventChannel.StreamHandler {

    companion object {
        const val METHOD_CHANNEL = "com.yettibear.cellfall/transport"
        const val EVENT_CHANNEL = "com.yettibear.cellfall/transport_events"
        const val PERMISSION_REQ_CODE = 0xCF11

        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEYSTORE_ALIAS = "cellfall_seed_wrap_v1"
        private const val SEED_VAULT_FILENAME = "cellfall_seed_vault.bin"
        private const val VAULT_META_PREFS = "cellfall_vault_meta"
        private const val VAULT_SEALED_PREF_KEY = "vault_sealed"
        private const val DEFAULT_CAPTIVE_SSID = "Emergency-Text-Network"

        // Canonical UUIDs synchronized with `crates/mesh-core/src/lib.rs`
        val SERVICE_UUID: UUID = UUID.fromString("cf110001-9150-4e58-8e2e-ce11fa110001")
        val WRITE_CHAR_UUID: UUID = UUID.fromString("cf110002-9150-4e58-8e2e-ce11fa110001")
        val NOTIFY_CHAR_UUID: UUID = UUID.fromString("cf110003-9150-4e58-8e2e-ce11fa110001")
        val NODE_INFO_CHAR_UUID: UUID = UUID.fromString("cf110004-9150-4e58-8e2e-ce11fa110001")
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

        private const val CHUNK_MAGIC: Byte = 0xCF.toByte()
        private const val MAX_CONCURRENT_GATT_CLIENTS = 7
        private const val PREFERRED_BLE_ATT_MTU = 247
        private const val MAX_BLE_CHUNK_DATA_BYTES = 240
        private const val BLE_ANNOUNCE_DEBOUNCE_MS = 15_000L
        private const val GATT_SERVICE_VERIFY_TIMEOUT_MS = 10_000L
        // L-23: 5-second GATT write/notification watchdog prevents overlapping writes on slow supervision intervals.
        private const val GATT_WRITE_CALLBACK_WATCHDOG_MS = 5_000L
        // C-5: Count a BLE link as verified only while a fresh cryptographically verified frame arrived within 300s.
        private const val BLE_PEER_VERIFIED_FRESHNESS_MS = 300_000L

        private const val WIFI_P2P_DISCOVERY_PORT = 19151
        private const val WIFI_P2P_HELLO_TOKEN = "CELLFALL_P2P_HELLO_V2"
        // NEW-MOB-2: Per-source and global sliding-window caps on UDP 19151 Wi-Fi Direct hello probes.
        private const val WIFI_P2P_HELLO_WINDOW_MS = 10_000L
        private const val WIFI_P2P_HELLO_MAX_PER_IP_PER_WINDOW = 1
        private const val WIFI_P2P_HELLO_MAX_GLOBAL_PER_WINDOW = 4
        private const val WIFI_P2P_HELLO_MAX_TRACKED_IPS = 64

        // Bounded BLE chunking & reassembly limits (`F-05`, `P2-23`, `P2-24`)
        // At default 23-byte ATT MTU (`16 B` payload/chunk), a `1400 B` max frame needs `ceil(1400/16) = 88 <= 96` chunks.
        private const val MAX_WIRE_FRAME_BYTES = 1400
        private const val MAX_CHUNKS_PER_FRAME = 96
        private const val MAX_TX_QUEUE_CHUNKS = 192
        private const val MAX_REASSEMBLY_BUFFERS_PER_PEER = 4
        private const val MAX_REASSEMBLY_BUFFERS_TOTAL = 64
        private const val MAX_REASSEMBLY_TOTAL_BYTES = 256 * 1024
        private const val REASSEMBLY_TTL_MS = 5_000L

        @Volatile
        private var instance: CellFallTransportPlugin? = null

        fun getInstance(context: Context): CellFallTransportPlugin {
            return instance ?: synchronized(this) {
                instance ?: CellFallTransportPlugin(context.applicationContext).also {
                    instance = it
                }
            }
        }

        fun peekInstance(): CellFallTransportPlugin? = instance
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private var currentActivity: Activity? = null
    private var attachedMessenger: BinaryMessenger? = null
    private var methodChannel: MethodChannel? = null
    private var eventChannel: EventChannel? = null
    private var eventSink: EventChannel.EventSink? = null
    private var pendingPermResult: MethodChannel.Result? = null

    private val bluetoothManager =
        appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val bluetoothAdapter: BluetoothAdapter? get() = bluetoothManager?.adapter
    private val locationManager =
        appContext.getSystemService(Context.LOCATION_SERVICE) as? LocationManager

    private var bleScanner: BluetoothLeScanner? = null
    private var bleAdvertiser: BluetoothLeAdvertiser? = null
    private var gattServer: BluetoothGattServer? = null
    private var localNodeSummaryUtf8: ByteArray = "CellFall™".toByteArray(Charsets.UTF_8)

    private val clientGatts = ConcurrentHashMap<String, BluetoothGatt>()
    private val gattConnectedPeers = ConcurrentHashMap.newKeySet<String>()
    private val gattServiceVerifiedPeers = ConcurrentHashMap.newKeySet<String>()
    // C-5: BLE peer MAC -> SystemClock.elapsedRealtime() when Dart confirmed a fresh verified Wire v2 frame.
    private val verifiedBleFramePeers = ConcurrentHashMap<String, Long>()
    private val peerMtus = ConcurrentHashMap<String, Int>()
    private val gattWriteQueues = ConcurrentHashMap<String, ArrayDeque<ByteArray>>()
    private val gattWriteBusy = ConcurrentHashMap<String, AtomicBoolean>()
    private val gattWriteInFlightSeq = ConcurrentHashMap<String, Int>()

    private val subscribedCentrals = ConcurrentHashMap<String, BluetoothDevice>()
    // H-9: Tracks centrals already reported during their physical L2CAP session so CCCD toggles cannot trigger announce storms!
    private val announcedSubscribedCentrals = ConcurrentHashMap.newKeySet<String>()
    @Volatile
    private var lastBleConnectEventElapsedMs: Long = 0L
    private val centralNotifyQueues = ConcurrentHashMap<String, ArrayDeque<ByteArray>>()
    private val centralNotifyBusy = ConcurrentHashMap<String, AtomicBoolean>()
    private val centralNotifyInFlightSeq = ConcurrentHashMap<String, Int>()

    // Bounded per-(address, msgId) BLE chunk reassembly table (`F-05`, `P2-24`)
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
    private val vaultLock = Any()

    // Wi-Fi Direct & Multicast / Captive Wi-Fi binding
    private val wifiManager =
        appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    private var multicastLock: WifiManager.MulticastLock? = null
    private val wifiP2pManager =
        appContext.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
    private var wifiP2pChannel: WifiP2pManager.Channel? = null
    private var wifiP2pReceiverRegistered = false
    @Volatile
    private var wifiP2pDiscoverySocket: DatagramSocket? = null
    @Volatile
    private var wifiP2pIsGroupOwner: Boolean = false
    @Volatile
    private var activeWifiP2pGroupOwnerIp: String? = null
    private val wifiP2pHelloRateLock = Any()
    private val wifiP2pHelloGlobalTimesMs = ArrayDeque<Long>()
    private val wifiP2pHelloPerIpTimesMs = LinkedHashMap<String, ArrayDeque<Long>>()

    private val connectivityManager =
        appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    private var captiveNetworkCallback: ConnectivityManager.NetworkCallback? = null

    private var bleRunning = false
    private var wifiDirectRunning = false

    fun attachActivity(activity: Activity, messenger: BinaryMessenger) {
        currentActivity = activity
        attachedMessenger = messenger
        methodChannel?.setMethodCallHandler(null)
        eventChannel?.setStreamHandler(null)
        methodChannel = MethodChannel(messenger, METHOD_CHANNEL).also {
            it.setMethodCallHandler(this)
        }
        eventChannel = EventChannel(messenger, EVENT_CHANNEL).also {
            it.setStreamHandler(this)
        }
    }

    /**
     * M-08 / P2-36: Cleanly detaches Flutter engine channels when `MainActivity.cleanUpFlutterEngine` fires.
     */
    fun onDetachedFromEngine(closingMessenger: BinaryMessenger) {
        if (attachedMessenger === closingMessenger || attachedMessenger == null) {
            attachedMessenger = null
            pendingPermResult?.success(false)
            pendingPermResult = null
            eventSink = null
            methodChannel?.setMethodCallHandler(null)
            eventChannel?.setStreamHandler(null)
            methodChannel = null
            eventChannel = null
        }
    }

    fun detachActivity(closingActivity: Activity) {
        if (currentActivity === closingActivity) {
            currentActivity = null
            attachedMessenger = null
            pendingPermResult?.success(false)
            pendingPermResult = null
            eventSink = null
            methodChannel?.setMethodCallHandler(null)
            eventChannel?.setStreamHandler(null)
            methodChannel = null
            eventChannel = null
        }
    }

    fun hasActiveRadios(): Boolean = bleRunning || wifiDirectRunning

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
            appContext.checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED
        }
    }

    /**
     * P2-L7: Android <= 12 (API <= 32) silently returns zero BLE scan / Wi-Fi P2P peers
     * if system Location Services are toggled off, even when runtime permissions are granted.
     */
    private fun isLocationToggleRequiredButDisabled(): Boolean {
        if (Build.VERSION.SDK_INT > Build.VERSION_CODES.S_V2) return false
        val lm = locationManager ?: return false
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            !lm.isLocationEnabled
        } else {
            @Suppress("DEPRECATION")
            !(lm.isProviderEnabled(LocationManager.GPS_PROVIDER) ||
                lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER))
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
        val intent = Intent(appContext, MeshForegroundService::class.java).apply {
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
                    appContext.startForegroundService(intent)
                } else {
                    appContext.startService(intent)
                }
            } else {
                appContext.stopService(intent)
            }
        } catch (_: Exception) {
        }
    }

    // -------------------------------------------------------------------------
    // 0. Hardware-Backed AndroidKeyStore (StrongBox / TEE) AES-256-GCM Seed Vault (`M-05`, `L-25`, `P2-25`)
    // -------------------------------------------------------------------------

    private fun buildVaultKeySpec(useStrongBox: Boolean): KeyGenParameterSpec {
        val builder = KeyGenParameterSpec.Builder(
            KEYSTORE_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        return builder.build()
    }

    private fun getOrCreateVaultSecretKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = ks.getEntry(KEYSTORE_ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) {
            return existing.secretKey
        }
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        // L-25: Prefer dedicated StrongBox HSM on API 28+ devices, falling back cleanly to hardware TEE!
        val canTryStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            appContext.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        if (canTryStrongBox) {
            try {
                keyGen.init(buildVaultKeySpec(useStrongBox = true))
                return keyGen.generateKey()
            } catch (_: StrongBoxUnavailableException) {
            } catch (_: ProviderException) {
            }
        }
        keyGen.init(buildVaultKeySpec(useStrongBox = false))
        return keyGen.generateKey()
    }

    private fun sealIdentitySeedToVault(seedHex: String, transferPhrase: String) {
        synchronized(vaultLock) {
            val secretKey = getOrCreateVaultSecretKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val iv = cipher.iv
            val jsonBytes = JSONObject()
                .put("seedHex", seedHex)
                .put("transferPhrase", transferPhrase)
                .toString()
                .toByteArray(Charsets.UTF_8)
            val ciphertext = cipher.doFinal(jsonBytes)

            val packed = ByteArray(1 + iv.size + ciphertext.size)
            packed[0] = iv.size.toByte()
            System.arraycopy(iv, 0, packed, 1, iv.size)
            System.arraycopy(ciphertext, 0, packed, 1 + iv.size, ciphertext.size)

            val vaultFile = File(appContext.filesDir, SEED_VAULT_FILENAME)
            val tmpFile = File(appContext.filesDir, "$SEED_VAULT_FILENAME.tmp")
            tmpFile.writeBytes(packed)
            if (!tmpFile.renameTo(vaultFile)) {
                vaultFile.writeBytes(packed)
                tmpFile.delete()
            }
            // M-05: Record persistent initialization sentinel so missing/deleted vault bytes NEVER look like a first boot!
            appContext.getSharedPreferences(VAULT_META_PREFS, Context.MODE_PRIVATE)
                .edit()
                .putBoolean(VAULT_SEALED_PREF_KEY, true)
                .commit()
        }
    }

    private fun openIdentitySeedFromVault(): Map<String, Any?> {
        synchronized(vaultLock) {
            val vaultFile = File(appContext.filesDir, SEED_VAULT_FILENAME)
            val tmpFile = File(appContext.filesDir, "$SEED_VAULT_FILENAME.tmp")
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val prefs = appContext.getSharedPreferences(VAULT_META_PREFS, Context.MODE_PRIVATE)
            val wasPreviouslyInitialized = prefs.getBoolean(VAULT_SEALED_PREF_KEY, false) ||
                ks.containsAlias(KEYSTORE_ALIAS) ||
                tmpFile.exists()

            if (!vaultFile.exists()) {
                if (wasPreviouslyInitialized) {
                    throw IllegalStateException(
                        "AndroidKeyStore seed vault file missing after initialization — refusing silent identity reset (M-05)",
                    )
                }
                return mapOf("exists" to false)
            }
            val packed = vaultFile.readBytes()
            if (packed.size < 29) {
                throw IllegalStateException("Corrupt AndroidKeyStore seed vault header")
            }
            val ivLen = packed[0].toInt() and 0xFF
            if (ivLen < 12 || ivLen > 16 || packed.size <= 1 + ivLen + 16) {
                throw IllegalStateException("Corrupt AndroidKeyStore seed vault IV length")
            }
            val iv = packed.copyOfRange(1, 1 + ivLen)
            val ciphertext = packed.copyOfRange(1 + ivLen, packed.size)

            val entry = ks.getEntry(KEYSTORE_ALIAS, null) as? KeyStore.SecretKeyEntry
                ?: throw IllegalStateException("Missing AndroidKeyStore wrapping key $KEYSTORE_ALIAS")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, entry.secretKey, GCMParameterSpec(128, iv))
            val plain = cipher.doFinal(ciphertext)
            val obj = JSONObject(String(plain, Charsets.UTF_8))
            val seedHex = obj.optString("seedHex", "")
            val transferPhrase = obj.optString("transferPhrase", "")
            if (seedHex.length != 64) {
                throw IllegalStateException("Decrypted AndroidKeyStore seedHex length invalid")
            }
            return mapOf(
                "exists" to true,
                "seedHex" to seedHex,
                "transferPhrase" to transferPhrase,
            )
        }
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getSecureStorageInfo" -> {
                result.success(
                    mapOf(
                        "filesDir" to appContext.filesDir.absolutePath,
                    ),
                )
            }
            "sealIdentitySeed" -> {
                val seedHex = call.argument<String>("seedHex") ?: ""
                val phrase = call.argument<String>("transferPhrase") ?: ""
                if (seedHex.length != 64) {
                    result.error("INVALID_SEED", "Expected 64-char hex seed", null)
                    return
                }
                try {
                    sealIdentitySeedToVault(seedHex, phrase)
                    result.success(true)
                } catch (e: Exception) {
                    result.error("KEYSTORE_SEAL_ERROR", e.message, null)
                }
            }
            "openIdentitySeed" -> {
                try {
                    result.success(openIdentitySeedFromVault())
                } catch (e: Exception) {
                    // Fail closed so Dart surfaces CorruptNodeStateException recovery UI (`P2-25`)!
                    result.error("CORRUPT_SEED_VAULT", e.message, null)
                }
            }
            "getStatus" -> {
                result.success(
                    mapOf(
                        "platform" to "android",
                        "sdkInt" to Build.VERSION.SDK_INT,
                        "permissionsGranted" to hasAllMeshPermissions(),
                        "locationToggleRequiredButDisabled" to isLocationToggleRequiredButDisabled(),
                        "bluetoothEnabled" to (bluetoothAdapter?.isEnabled == true),
                        "bleRunning" to bleRunning,
                        "blePeersConnected" to (gattServiceVerifiedPeers.size + subscribedCentrals.size),
                        "bleVerifiedPeersConnected" to countFreshVerifiedBlePeers(),
                        "wifiDirectRunning" to wifiDirectRunning,
                    ),
                )
            }
            "requestPermissions" -> {
                if (hasAllMeshPermissions()) {
                    result.success(true)
                } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    val act = currentActivity
                    if (act == null) {
                        result.success(false)
                        return
                    }
                    pendingPermResult = result
                    val toRequest = requiredPermissions().toMutableList()
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                        appContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
                        PackageManager.PERMISSION_GRANTED
                    ) {
                        toRequest.add(Manifest.permission.POST_NOTIFICATIONS)
                    }
                    act.requestPermissions(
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
                stopBleMeshInternal(syncService = true)
                result.success(true)
            }
            "markBlePeerVerified" -> {
                val addr = call.argument<String>("peerAddress") ?: ""
                if (addr.isNotBlank() &&
                    (gattServiceVerifiedPeers.contains(addr) || subscribedCentrals.containsKey(addr))
                ) {
                    verifiedBleFramePeers[addr] = SystemClock.elapsedRealtime()
                    result.success(true)
                } else {
                    result.success(false)
                }
            }
            "txBleFrame" -> {
                val wireHex = call.argument<String>("wireHex") ?: ""
                val requireVerifiedPeers = call.argument<Boolean>("requireVerifiedPeers") ?: false
                val raw = hexToBytes(wireHex)
                if (raw == null || raw.isEmpty() || raw.size > MAX_WIRE_FRAME_BYTES) {
                    result.success(0)
                } else {
                    val sentCount = broadcastBleBytes(raw, requireVerifiedPeers)
                    result.success(sentCount)
                }
            }
            "startWifiDirect" -> {
                val ok = startWifiDirectInternal()
                result.success(ok)
            }
            "stopWifiDirect" -> {
                stopWifiDirectInternal(syncService = true)
                result.success(true)
            }
            "connectWifiDirectPeer" -> {
                val address = call.argument<String>("deviceAddress") ?: ""
                connectWifiDirectPeerInternal(address, result)
            }
            "bindCaptiveWifi" -> {
                val enable = call.argument<Boolean>("enable") ?: true
                val ssid = call.argument<String>("ssid") ?: DEFAULT_CAPTIVE_SSID
                bindCaptiveWifiInternal(enable, ssid)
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
        if (isLocationToggleRequiredButDisabled()) {
            emitEvent(
                mapOf(
                    "type" to "ble_error",
                    "reason" to "location_toggle_disabled_api32",
                ),
            )
            return false
        }
        val adapter = bluetoothAdapter ?: return false
        if (!adapter.isEnabled) return false

        acquireMulticastLock()
        if (bleRunning) return true

        // A. Open Peripheral GATT Server using `appContext` (`P2-26`)
        val server = bluetoothManager?.openGattServer(appContext, gattServerCallback)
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
                "peers" to (gattServiceVerifiedPeers.size + subscribedCentrals.size),
            ),
        )
        return true
    }

    private fun stopBleMeshInternal(syncService: Boolean) {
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
        gattServiceVerifiedPeers.clear()
        verifiedBleFramePeers.clear()
        peerMtus.clear()
        gattWriteQueues.clear()
        gattWriteBusy.clear()
        gattWriteInFlightSeq.clear()
        subscribedCentrals.clear()
        announcedSubscribedCentrals.clear()
        centralNotifyQueues.clear()
        centralNotifyBusy.clear()
        centralNotifyInFlightSeq.clear()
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
        if (syncService) {
            syncForegroundServiceState()
        }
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

    private fun cleanupClientPeer(addr: String, gattToClose: BluetoothGatt?) {
        gattConnectedPeers.remove(addr)
        gattServiceVerifiedPeers.remove(addr)
        verifiedBleFramePeers.remove(addr)
        if (gattToClose != null) {
            clientGatts.remove(addr, gattToClose)
        } else {
            clientGatts.remove(addr)
        }
        peerMtus.remove(addr)
        gattWriteQueues.remove(addr)
        gattWriteBusy.remove(addr)
        gattWriteInFlightSeq.remove(addr)
        purgePeerReassembly(addr)
        try {
            gattToClose?.disconnect()
        } catch (_: Exception) {
        }
        try {
            gattToClose?.close()
        } catch (_: Exception) {
        }
    }

    /**
     * P2-35: Evict peers after 10s unless BOTH L2CAP connection AND `SERVICE_UUID` GATT discovery succeeded!
     * Closes connected-but-unverified zombie peers holding the 7-slot `clientGatts` pool.
     */
    private fun evictUnverifiedGattIfTimedOut(addr: String, expectedGatt: BluetoothGatt) {
        if (!gattServiceVerifiedPeers.contains(addr) && clientGatts[addr] === expectedGatt) {
            cleanupClientPeer(addr, expectedGatt)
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
                    device.connectGatt(appContext, false, gattClientCallback, BluetoothDevice.TRANSPORT_LE)
                } else {
                    device.connectGatt(appContext, false, gattClientCallback)
                }
                if (gatt != null) {
                    if (clientGatts.putIfAbsent(addr, gatt) != null) {
                        try {
                            gatt.close()
                        } catch (_: Exception) {
                        }
                        return
                    }
                    mainHandler.postDelayed(
                        { evictUnverifiedGattIfTimedOut(addr, gatt) },
                        GATT_SERVICE_VERIFY_TIMEOUT_MS,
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
                // P2-26: Request 247-byte BLE 4.2/5.0 single-PDU ATT MTU (not 512) for clean L2CAP framing!
                if (!gatt.requestMtu(PREFERRED_BLE_ATT_MTU)) {
                    gatt.discoverServices()
                }
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED || status != BluetoothGatt.GATT_SUCCESS) {
                cleanupClientPeer(addr, gatt)
                emitEvent(
                    mapOf(
                        "type" to "ble_peer_disconnected",
                        "address" to addr,
                        "peers" to (gattServiceVerifiedPeers.size + subscribedCentrals.size),
                    ),
                )
            }
        }

        override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                peerMtus[gatt.device.address] = mtu.coerceIn(23, PREFERRED_BLE_ATT_MTU)
            }
            gatt.discoverServices()
        }

        override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
            val addr = gatt.device.address
            if (status != BluetoothGatt.GATT_SUCCESS) {
                cleanupClientPeer(addr, gatt)
                return
            }
            val svc = gatt.getService(SERVICE_UUID)
            val writeChar = svc?.getCharacteristic(WRITE_CHAR_UUID)
            if (svc == null || writeChar == null) {
                // Non-CellFall GATT peripheral — release slot immediately (`P2-35`)!
                cleanupClientPeer(addr, gatt)
                return
            }
            val newlyVerified = gattServiceVerifiedPeers.add(addr)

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
            val nowElapsed = SystemClock.elapsedRealtime()
            if (newlyVerified &&
                (lastBleConnectEventElapsedMs == 0L ||
                    nowElapsed - lastBleConnectEventElapsedMs >= BLE_ANNOUNCE_DEBOUNCE_MS)
            ) {
                lastBleConnectEventElapsedMs = nowElapsed
                emitEvent(
                    mapOf(
                        "type" to "ble_peer_connected",
                        "address" to addr,
                        "mtu" to (peerMtus[addr] ?: 23),
                        "peers" to (gattServiceVerifiedPeers.size + subscribedCentrals.size),
                    ),
                )
            } else {
                emitEvent(
                    mapOf(
                        "type" to "ble_state",
                        "running" to bleRunning,
                        "peers" to (gattServiceVerifiedPeers.size + subscribedCentrals.size),
                    ),
                )
            }
        }

        override fun onCharacteristicWrite(
            gatt: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int,
        ) {
            val addr = gatt.device.address
            gattWriteInFlightSeq.remove(addr)
            drainNextClientChunk(addr, gatt)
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
                val addr = device.address
                subscribedCentrals.remove(addr)
                announcedSubscribedCentrals.remove(addr)
                verifiedBleFramePeers.remove(addr)
                centralNotifyQueues.remove(addr)
                centralNotifyBusy.remove(addr)
                centralNotifyInFlightSeq.remove(addr)
                peerMtus.remove(addr)
                purgePeerReassembly(addr)
                emitEvent(
                    mapOf(
                        "type" to "ble_peer_disconnected",
                        "address" to addr,
                        "peers" to (gattServiceVerifiedPeers.size + subscribedCentrals.size),
                    ),
                )
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            peerMtus[device.address] = mtu.coerceIn(23, PREFERRED_BLE_ATT_MTU)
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
                val disable = value != null && value.size >= 2 && value[0].toInt() == 0 && value[1].toInt() == 0
                if (disable) {
                    subscribedCentrals.remove(device.address)
                    verifiedBleFramePeers.remove(device.address)
                    centralNotifyQueues.remove(device.address)
                    centralNotifyBusy.remove(device.address)
                    emitEvent(
                        mapOf(
                            "type" to "ble_state",
                            "running" to bleRunning,
                            "peers" to (gattServiceVerifiedPeers.size + subscribedCentrals.size),
                        ),
                    )
                } else {
                    val wasNew = subscribedCentrals.put(device.address, device) == null
                    // H-9: Decouple CCCD writes from `ble_peer_connected` announce triggers!
                    // A subscribing central can NEVER trigger repeated announces by toggling CCCD (`0x2902`);
                    // we update `ble_state` at most once on transition and rely on periodic/central-initiated discovery.
                    if (wasNew && announcedSubscribedCentrals.add(device.address)) {
                        emitEvent(
                            mapOf(
                                "type" to "ble_state",
                                "running" to bleRunning,
                                "peers" to (gattServiceVerifiedPeers.size + subscribedCentrals.size),
                            ),
                        )
                    }
                }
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
            if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
            }
            if (!preparedWrite && offset == 0 && characteristic.uuid == WRITE_CHAR_UUID && value != null) {
                handleInboundBleChunk(device.address, value)
            }
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            val addr = device.address
            centralNotifyInFlightSeq.remove(addr)
            drainNextCentralNotification(addr)
        }
    }

    private fun chunkWireFrame(wireBytes: ByteArray, mtu: Int): List<ByteArray> {
        val cappedMtu = mtu.coerceIn(23, PREFERRED_BLE_ATT_MTU)
        val dataPerChunk = (cappedMtu - 7).coerceIn(16, MAX_BLE_CHUNK_DATA_BYTES)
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

    private fun purgePeerReassembly(peerAddr: String) {
        synchronized(reassemblyLock) {
            val it = reassembly.entries.iterator()
            while (it.hasNext()) {
                val entry = it.next()
                if (entry.value.peerAddr == peerAddr) {
                    reassemblyTotalBytes = (reassemblyTotalBytes - entry.value.byteCount).coerceAtLeast(0)
                    it.remove()
                }
            }
        }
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

    /**
     * P2-24: Fair per-peer eviction when `MAX_REASSEMBLY_BUFFERS_TOTAL` or `MAX_REASSEMBLY_TOTAL_BYTES`
     * is reached — evicts the oldest partial buffer belonging to the peer currently holding the most
     * reassembly slots so spoofed/rotating MACs can never globally starve new honest senders.
     */
    private fun evictHoggingReassemblyBufferLocked(): Boolean {
        if (reassembly.isEmpty()) return false
        val countsByPeer = HashMap<String, Int>()
        for (b in reassembly.values) {
            countsByPeer[b.peerAddr] = (countsByPeer[b.peerAddr] ?: 0) + 1
        }
        var victimKey: String? = null
        var victimScore = -1
        var victimCreatedAt = Long.MAX_VALUE
        for ((k, b) in reassembly) {
            val c = countsByPeer[b.peerAddr] ?: 1
            if (c > victimScore || (c == victimScore && b.createdAtMs < victimCreatedAt)) {
                victimScore = c
                victimCreatedAt = b.createdAtMs
                victimKey = k
            }
        }
        val removed = victimKey?.let { reassembly.remove(it) } ?: return false
        reassemblyTotalBytes = (reassemblyTotalBytes - removed.byteCount).coerceAtLeast(0)
        return true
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
        if (total <= 0 || total > MAX_CHUNKS_PER_FRAME || idx >= total) return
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
                val peerActive = reassembly.values.count { it.peerAddr == peerAddr }
                if (peerActive >= MAX_REASSEMBLY_BUFFERS_PER_PEER) {
                    // Evict this peer's own oldest incomplete buffer so newer messages aren't blocked
                    val ownOldest = reassembly.entries
                        .filter { it.value.peerAddr == peerAddr }
                        .minByOrNull { it.value.createdAtMs }
                        ?.key
                    if (ownOldest != null) {
                        val old = reassembly.remove(ownOldest)
                        if (old != null) {
                            reassemblyTotalBytes = (reassemblyTotalBytes - old.byteCount).coerceAtLeast(0)
                        }
                    } else {
                        return
                    }
                }
                while (reassembly.size >= MAX_REASSEMBLY_BUFFERS_TOTAL) {
                    if (!evictHoggingReassemblyBufferLocked()) return
                }
                buf = ReassemblyBuf(peerAddr, total, nowMs, 0, HashMap())
                reassembly[key] = buf
            } else if (buf.total != total) {
                reassemblyTotalBytes = (reassemblyTotalBytes - buf.byteCount).coerceAtLeast(0)
                reassembly.remove(key)
                return
            }

            val existingPart = buf.parts[idx]
            val deltaBytes = slice.size - (existingPart?.size ?: 0)
            if (buf.byteCount + deltaBytes > MAX_WIRE_FRAME_BYTES) {
                reassemblyTotalBytes = (reassemblyTotalBytes - buf.byteCount).coerceAtLeast(0)
                reassembly.remove(key)
                return
            }
            while (reassemblyTotalBytes + deltaBytes > MAX_REASSEMBLY_TOTAL_BYTES) {
                if (!evictHoggingReassemblyBufferLocked()) {
                    reassemblyTotalBytes = (reassemblyTotalBytes - buf.byteCount).coerceAtLeast(0)
                    reassembly.remove(key)
                    return
                }
                if (!reassembly.containsKey(key)) return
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

    private fun isBlePeerFreshVerified(addr: String, nowElapsedMs: Long): Boolean {
        val verifiedAt = verifiedBleFramePeers[addr] ?: return false
        return (nowElapsedMs - verifiedAt) in 0L..BLE_PEER_VERIFIED_FRESHNESS_MS
    }

    private fun countFreshVerifiedBlePeers(): Int {
        val nowElapsed = SystemClock.elapsedRealtime()
        var count = 0
        for (addr in gattServiceVerifiedPeers) {
            if (isBlePeerFreshVerified(addr, nowElapsed)) count += 1
        }
        for (addr in subscribedCentrals.keys) {
            if (!gattServiceVerifiedPeers.contains(addr) && isBlePeerFreshVerified(addr, nowElapsed)) {
                count += 1
            }
        }
        return count
    }

    private fun broadcastBleBytes(wireBytes: ByteArray, requireVerifiedPeers: Boolean): Int {
        val nowElapsed = SystemClock.elapsedRealtime()
        var totalTargets = 0
        var verifiedTargets = 0

        // 1. Write to verified BLE GATT servers (we are Central) with whole-frame queue admission (`P2-23`, `P2-35`)
        for ((addr, gatt) in clientGatts) {
            if (!gattServiceVerifiedPeers.contains(addr)) continue
            val svc = gatt.getService(SERVICE_UUID) ?: continue
            val writeChar = svc.getCharacteristic(WRITE_CHAR_UUID) ?: continue
            val mtu = peerMtus[addr] ?: 23
            val chunks = chunkWireFrame(wireBytes, mtu)
            if (chunks.size > MAX_CHUNKS_PER_FRAME) continue

            val queue = gattWriteQueues.getOrPut(addr) { ArrayDeque() }
            val admitted = synchronized(queue) {
                // Shed whole incoming frame rather than slicing head chunks off an in-flight frame (`P2-23`)!
                if (queue.size + chunks.size > MAX_TX_QUEUE_CHUNKS) {
                    false
                } else {
                    for (c in chunks) queue.addLast(c)
                    true
                }
            }
            if (!admitted) continue

            val busy = gattWriteBusy.getOrPut(addr) { AtomicBoolean(false) }
            if (busy.compareAndSet(false, true)) {
                drainNextClientChunk(addr, gatt, writeChar)
            }
            totalTargets += 1
            if (isBlePeerFreshVerified(addr, nowElapsed)) {
                verifiedTargets += 1
            }
        }

        // 2. Notify subscribed BLE Centrals (we are Peripheral) paced sequentially via `onNotificationSent` (`P2-23`)
        val server = gattServer
        val notifyChar = server?.getService(SERVICE_UUID)?.getCharacteristic(NOTIFY_CHAR_UUID)
        if (server != null && notifyChar != null) {
            for ((addr, _) in subscribedCentrals) {
                val mtu = peerMtus[addr] ?: 23
                val chunks = chunkWireFrame(wireBytes, mtu)
                if (chunks.size > MAX_CHUNKS_PER_FRAME) continue

                val queue = centralNotifyQueues.getOrPut(addr) { ArrayDeque() }
                val admitted = synchronized(queue) {
                    if (queue.size + chunks.size > MAX_TX_QUEUE_CHUNKS) {
                        false
                    } else {
                        for (c in chunks) queue.addLast(c)
                        true
                    }
                }
                if (!admitted) continue

                val busy = centralNotifyBusy.getOrPut(addr) { AtomicBoolean(false) }
                if (busy.compareAndSet(false, true)) {
                    drainNextCentralNotification(addr)
                }
                totalTargets += 1
                if (isBlePeerFreshVerified(addr, nowElapsed)) {
                    verifiedTargets += 1
                }
            }
        }
        return if (requireVerifiedPeers) verifiedTargets else totalTargets
    }

    private fun releaseClientBusyAndRescheduleIfNonEmpty(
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

    /**
     * P2-23: Non-destructive `peekFirst()` until `writeCharacteristic` initiates with `SUCCESS`,
     * paired with a 2-second callback watchdog so a missed `onCharacteristicWrite` never wedges `gattWriteBusy`.
     */
    private fun drainNextClientChunk(
        addr: String,
        gatt: BluetoothGatt,
        explicitChar: BluetoothGattCharacteristic? = null,
    ) {
        val queue = gattWriteQueues[addr]
        val nextChunk = if (queue != null) {
            synchronized(queue) { queue.peekFirst() }
        } else {
            null
        }
        if (nextChunk == null) {
            releaseClientBusyAndRescheduleIfNonEmpty(addr, gatt, explicitChar)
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
            if (initiated) {
                if (queue != null) {
                    synchronized(queue) {
                        if (queue.peekFirst() === nextChunk) {
                            queue.pollFirst()
                        }
                    }
                }
                val token = (gattWriteInFlightSeq[addr] ?: 0) + 1
                gattWriteInFlightSeq[addr] = token
                mainHandler.postDelayed(
                    {
                        if (gattWriteInFlightSeq.remove(addr, token)) {
                            releaseClientBusyAndRescheduleIfNonEmpty(addr, gatt, ch)
                        }
                    },
                    GATT_WRITE_CALLBACK_WATCHDOG_MS,
                )
            } else {
                // Stack returned busy — chunk remains intact at head of `queue`; retry after 25ms (`P2-23`)!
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

    private fun releaseCentralNotifyBusyAndReschedule(addr: String) {
        val busy = centralNotifyBusy[addr] ?: return
        busy.set(false)
        val queue = centralNotifyQueues[addr] ?: return
        val hasMore = synchronized(queue) { queue.isNotEmpty() }
        if (hasMore && busy.compareAndSet(false, true)) {
            mainHandler.post { drainNextCentralNotification(addr) }
        }
    }

    private fun drainNextCentralNotification(addr: String) {
        val server = gattServer
        val device = subscribedCentrals[addr]
        val notifyChar = server?.getService(SERVICE_UUID)?.getCharacteristic(NOTIFY_CHAR_UUID)
        val queue = centralNotifyQueues[addr]
        if (server == null || device == null || notifyChar == null || queue == null) {
            centralNotifyBusy[addr]?.set(false)
            return
        }
        val nextChunk = synchronized(queue) { queue.peekFirst() }
        if (nextChunk == null) {
            releaseCentralNotifyBusyAndReschedule(addr)
            return
        }
        try {
            val initiated = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                server.notifyCharacteristicChanged(device, notifyChar, false, nextChunk) ==
                    BluetoothStatusCodes.SUCCESS
            } else {
                @Suppress("DEPRECATION")
                run {
                    notifyChar.value = nextChunk
                    server.notifyCharacteristicChanged(device, notifyChar, false)
                }
            }
            if (initiated) {
                synchronized(queue) {
                    if (queue.peekFirst() === nextChunk) {
                        queue.pollFirst()
                    }
                }
                val token = (centralNotifyInFlightSeq[addr] ?: 0) + 1
                centralNotifyInFlightSeq[addr] = token
                mainHandler.postDelayed(
                    {
                        if (centralNotifyInFlightSeq.remove(addr, token)) {
                            releaseCentralNotifyBusyAndReschedule(addr)
                        }
                    },
                    GATT_WRITE_CALLBACK_WATCHDOG_MS,
                )
            } else {
                centralNotifyBusy[addr]?.set(false)
                mainHandler.postDelayed(
                    {
                        val busy = centralNotifyBusy[addr]
                        if (busy != null && busy.compareAndSet(false, true)) {
                            drainNextCentralNotification(addr)
                        }
                    },
                    25L,
                )
            }
        } catch (_: Exception) {
            centralNotifyBusy[addr]?.set(false)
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
                            val goIp = info.groupOwnerAddress?.hostAddress ?: "192.168.49.1"
                            activeWifiP2pGroupOwnerIp = goIp
                            wifiP2pIsGroupOwner = info.isGroupOwner
                            // L-24 / P2-35 / NEW-MOB-2: Complete bidirectional Wi-Fi Direct peer discovery!
                            // Android gives both peers `groupOwnerIp`, so the GO starts a subnet-gated & rate-limited
                            // UDP discovery listener on port 19151 while the client sends a hello beacon to `goIp:19151`.
                            if (info.isGroupOwner) {
                                startWifiP2pGroupOwnerDiscoveryServer(goIp)
                            } else {
                                sendWifiP2pClientHelloToGo(goIp)
                            }
                            emitEvent(
                                mapOf(
                                    "type" to "wifi_p2p_connected",
                                    "groupFormed" to true,
                                    "isGroupOwner" to info.isGroupOwner,
                                    "groupOwnerIp" to goIp,
                                ),
                            )
                        } else {
                            stopWifiP2pDiscoverySocket()
                        }
                    }
                }
            }
        }
    }

    private fun isPeerInActiveWifiP2pGroupSubnet(peerAddr: InetAddress?): Boolean {
        if (!wifiP2pIsGroupOwner) return false
        val goIpStr = activeWifiP2pGroupOwnerIp ?: return false
        val peerV4 = peerAddr as? Inet4Address ?: return false
        if (peerV4.isLoopbackAddress || peerV4.isAnyLocalAddress || peerV4.isMulticastAddress) {
            return false
        }
        val goV4 = try {
            InetAddress.getByName(goIpStr) as? Inet4Address
        } catch (_: Exception) {
            null
        } ?: return false
        val goBytes = goV4.address
        val peerBytes = peerV4.address
        return goBytes.size == 4 &&
            peerBytes.size == 4 &&
            goBytes[0] == peerBytes[0] &&
            goBytes[1] == peerBytes[1] &&
            goBytes[2] == peerBytes[2] &&
            goBytes[3] != peerBytes[3]
    }

    private fun allowWifiP2pHelloProbe(peerIp: String): Boolean {
        val nowElapsed = SystemClock.elapsedRealtime()
        synchronized(wifiP2pHelloRateLock) {
            while (wifiP2pHelloGlobalTimesMs.isNotEmpty() &&
                nowElapsed - wifiP2pHelloGlobalTimesMs.peekFirst()!! >= WIFI_P2P_HELLO_WINDOW_MS
            ) {
                wifiP2pHelloGlobalTimesMs.pollFirst()
            }
            if (wifiP2pHelloGlobalTimesMs.size >= WIFI_P2P_HELLO_MAX_GLOBAL_PER_WINDOW) {
                return false
            }
            val perIpQueue = wifiP2pHelloPerIpTimesMs.getOrPut(peerIp) { ArrayDeque() }
            while (perIpQueue.isNotEmpty() &&
                nowElapsed - perIpQueue.peekFirst()!! >= WIFI_P2P_HELLO_WINDOW_MS
            ) {
                perIpQueue.pollFirst()
            }
            if (perIpQueue.size >= WIFI_P2P_HELLO_MAX_PER_IP_PER_WINDOW) {
                return false
            }
            perIpQueue.addLast(nowElapsed)
            wifiP2pHelloGlobalTimesMs.addLast(nowElapsed)
            while (wifiP2pHelloPerIpTimesMs.size > WIFI_P2P_HELLO_MAX_TRACKED_IPS) {
                val eldestKey = wifiP2pHelloPerIpTimesMs.keys.firstOrNull() ?: break
                wifiP2pHelloPerIpTimesMs.remove(eldestKey)
            }
            return true
        }
    }

    private fun startWifiP2pGroupOwnerDiscoveryServer(goIp: String) {
        if (wifiP2pDiscoverySocket != null) return
        val sock = try {
            DatagramSocket(null).apply {
                reuseAddress = true
                val bindAddr = try {
                    InetSocketAddress(InetAddress.getByName(goIp), WIFI_P2P_DISCOVERY_PORT)
                } catch (_: Exception) {
                    InetSocketAddress(WIFI_P2P_DISCOVERY_PORT)
                }
                bind(bindAddr)
            }
        } catch (_: Exception) {
            try {
                DatagramSocket(null).apply {
                    reuseAddress = true
                    bind(InetSocketAddress(WIFI_P2P_DISCOVERY_PORT))
                }
            } catch (_: Exception) {
                return
            }
        }
        wifiP2pDiscoverySocket = sock
        Thread(
            {
                val buf = ByteArray(128)
                val expected = WIFI_P2P_HELLO_TOKEN.toByteArray(Charsets.UTF_8)
                while (!sock.isClosed && wifiP2pDiscoverySocket === sock) {
                    try {
                        val pkt = DatagramPacket(buf, buf.size)
                        sock.receive(pkt)
                        // NEW-MOB-2: Exact token length, active P2P group /24 subnet check, and per-IP + global rate limit!
                        if (pkt.length == expected.size && isPeerInActiveWifiP2pGroupSubnet(pkt.address)) {
                            var diff = 0
                            for (i in expected.indices) {
                                diff = diff or (buf[i].toInt() xor expected[i].toInt())
                            }
                            val peerIp = pkt.address?.hostAddress
                            if (diff == 0 && !peerIp.isNullOrBlank() && allowWifiP2pHelloProbe(peerIp)) {
                                emitEvent(
                                    mapOf(
                                        "type" to "wifi_p2p_peer_ip",
                                        "peerIp" to peerIp,
                                    ),
                                )
                            }
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
            },
            "cellfall-wifip2p-go-discovery",
        ).apply {
            isDaemon = true
            start()
        }
    }

    private fun sendWifiP2pClientHelloToGo(goIp: String) {
        val sock = wifiP2pDiscoverySocket
        wifiP2pDiscoverySocket = null
        try {
            sock?.close()
        } catch (_: Exception) {
        }
        Thread(
            {
                val payload = WIFI_P2P_HELLO_TOKEN.toByteArray(Charsets.UTF_8)
                for (attempt in 0 until 3) {
                    try {
                        DatagramSocket().use { clientSock ->
                            val target = InetAddress.getByName(goIp)
                            val pkt = DatagramPacket(
                                payload,
                                payload.size,
                                target,
                                WIFI_P2P_DISCOVERY_PORT,
                            )
                            clientSock.send(pkt)
                        }
                    } catch (_: Exception) {
                    }
                    try {
                        Thread.sleep(250L * (attempt + 1))
                    } catch (_: InterruptedException) {
                        break
                    }
                }
            },
            "cellfall-wifip2p-client-hello",
        ).apply {
            isDaemon = true
            start()
        }
    }

    private fun stopWifiP2pDiscoverySocket() {
        wifiP2pIsGroupOwner = false
        activeWifiP2pGroupOwnerIp = null
        synchronized(wifiP2pHelloRateLock) {
            wifiP2pHelloGlobalTimesMs.clear()
            wifiP2pHelloPerIpTimesMs.clear()
        }
        val sock = wifiP2pDiscoverySocket
        wifiP2pDiscoverySocket = null
        try {
            sock?.close()
        } catch (_: Exception) {
        }
    }

    private fun startWifiDirectInternal(): Boolean {
        if (!hasAllMeshPermissions()) return false
        if (isLocationToggleRequiredButDisabled()) return false
        val mgr = wifiP2pManager ?: return false
        acquireMulticastLock()
        if (wifiP2pChannel == null) {
            wifiP2pChannel = mgr.initialize(appContext, Looper.getMainLooper(), null)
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
                appContext.registerReceiver(wifiP2pReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                appContext.registerReceiver(wifiP2pReceiver, filter)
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

    private fun stopWifiDirectInternal(syncService: Boolean) {
        stopWifiP2pDiscoverySocket()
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
                appContext.unregisterReceiver(wifiP2pReceiver)
            } catch (_: Exception) {
            }
            wifiP2pReceiverRegistered = false
        }
        wifiDirectRunning = false
        if (syncService) {
            syncForegroundServiceState()
        }
        emitEvent(mapOf("type" to "wifi_p2p_state", "running" to false))
    }

    // -------------------------------------------------------------------------
    // 3. Android 10+ Scoped Captive-Portal Wi-Fi Binder (`192.168.4.1`, `P2-36`)
    // -------------------------------------------------------------------------

    private fun bindCaptiveWifiInternal(enable: Boolean, ssid: String = DEFAULT_CAPTIVE_SSID) {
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

        val targetSsid = ssid.ifBlank { DEFAULT_CAPTIVE_SSID }
        val builder = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)

        // P2-36: Scope network binding to the CellFall™ captive portal SSID on Android 10+ (API 29+)
        // so `bindProcessToNetwork` never hijacks sockets onto an unrelated local IoT / dashcam AP!
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val specifier = WifiNetworkSpecifier.Builder()
                .setSsid(targetSsid)
                .build()
            builder.setNetworkSpecifier(specifier)
        }
        val req = builder.build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                cm.bindProcessToNetwork(network)
                acquireMulticastLock()
                emitEvent(
                    mapOf(
                        "type" to "captive_wifi_bound",
                        "bound" to true,
                        "ssid" to targetSsid,
                    ),
                )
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

    fun shutdownFromService() {
        stopBleMeshInternal(syncService = false)
        stopWifiDirectInternal(syncService = false)
        bindCaptiveWifiInternal(false)
        releaseMulticastLock()
    }

    fun shutdown() {
        stopBleMeshInternal(syncService = true)
        stopWifiDirectInternal(syncService = true)
        bindCaptiveWifiInternal(false)
        releaseMulticastLock()
        methodChannel?.setMethodCallHandler(null)
        eventChannel?.setStreamHandler(null)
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
