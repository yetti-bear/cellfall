package com.yettibear.cellfall

import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine

class MainActivity : FlutterActivity() {
    private var transportPlugin: CellFallTransportPlugin? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val plugin = CellFallTransportPlugin.getInstance(applicationContext)
        plugin.attachActivity(this, flutterEngine.dartExecutor.binaryMessenger)
        transportPlugin = plugin
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        if (transportPlugin?.onRequestPermissionsResult(requestCode, grantResults) == true) {
            return
        }
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
    }

    override fun onDestroy() {
        val plugin = transportPlugin
        // P2-26: Detach UI Activity & channels without killing BLE GATT / Wi-Fi Direct radios
        // while MeshForegroundService is keeping off-grid emergency relay active in the background!
        plugin?.detachActivity(this)
        if (plugin != null && !plugin.hasActiveRadios()) {
            plugin.shutdown()
        }
        transportPlugin = null
        super.onDestroy()
    }
}
