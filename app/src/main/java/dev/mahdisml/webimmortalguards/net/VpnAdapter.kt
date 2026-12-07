package dev.mahdisml.webimmortalguards.net

import android.os.ParcelFileDescriptor
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicInteger

/**
 * Owns the Xray -> local SOCKS5 -> Hev tun2socks lifecycle.
 * No server credential is written to disk or emitted to logs.
 */
class VpnAdapter(private val vpnService: android.net.VpnService) {
    private val context = vpnService.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleGeneration = AtomicInteger(0)

    @Volatile private var tunnel: XrayHevTunnel? = null
    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var activeUri: String? = null

    fun start(tunInterface: ParcelFileDescriptor, configUri: String, onReady: (Boolean) -> Unit) {
        val generation = lifecycleGeneration.incrementAndGet()
        tun = tunInterface
        activeUri = configUri
        scope.launch {
            val success = startTunnel(configUri, tunInterface, generation)
            withContext(Dispatchers.Main) { onReady(success) }
        }
    }

    @Synchronized
    private fun startTunnel(
        configUri: String,
        tunInterface: ParcelFileDescriptor,
        generation: Int
    ): Boolean {
        return try {
            tunnel?.stop()
            val parsed = ShadowsocksUriParser.parse(configUri)
            val candidate = XrayHevTunnel(context, vpnService, tunInterface, parsed)
            if (generation != lifecycleGeneration.get()) return false
            if (!candidate.start()) return false
            if (generation != lifecycleGeneration.get()) {
                candidate.stop()
                return false
            }
            tunnel = candidate
            true
        } catch (error: Exception) {
            Log.e("VpnAdapter", "Unable to start Xray/Hev pipeline", error)
            false
        }
    }

    fun recover(onReady: (Boolean) -> Unit) {
        val currentTun = tun
        val uri = activeUri
        if (currentTun == null || uri.isNullOrBlank()) {
            onReady(false)
            return
        }
        if (isOn()) {
            onReady(true)
            return
        }
        val generation = lifecycleGeneration.incrementAndGet()
        scope.launch {
            tunnel?.stop()
            tunnel = null
            val success = startTunnel(uri, currentTun, generation)
            withContext(Dispatchers.Main) { onReady(success) }
        }
    }

    @Synchronized
    fun stop() {
        lifecycleGeneration.incrementAndGet()
        val current = tunnel
        tunnel = null
        activeUri = null
        tun = null
        try {
            current?.stop()
        } catch (error: Exception) {
            Log.w("VpnAdapter", "Tunnel stop returned an error", error)
        }
    }

    fun isOn(): Boolean = tunnel?.isRunning() == true

    fun release() = stop()
}
