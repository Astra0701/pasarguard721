package dev.mahdisml.webimmortalguards.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import dev.mahdisml.webimmortalguards.net.VpnAdapter
import java.util.concurrent.atomic.AtomicBoolean

/**
 * One coordinator for network awareness, minimal network memory and recovery.
 * It deliberately stores no SSIDs, IP addresses, domains, or traffic contents.
 */
class SmartCoreEngine(
    context: Context,
    private val adapter: VpnAdapter
) {
    private val appContext = context.applicationContext
    private val connectivity =
        appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val memory = NetworkMemory(appContext)
    private val healing = SelfHealingController(adapter, memory)
    private var registered = false

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            recordCurrentNetwork(network)
        }

        override fun onCapabilitiesChanged(
            network: Network,
            capabilities: NetworkCapabilities
        ) {
            memory.recordNetwork(networkType(capabilities))
        }

        override fun onLost(network: Network) {
            // Android may be switching between transports. Record only the
            // connectivity state; the next available network is handled below.
            memory.recordNetwork("offline")
        }
    }

    @Synchronized
    fun start() {
        if (registered) return
        try {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            connectivity.registerNetworkCallback(request, networkCallback)
            registered = true
        } catch (error: Exception) {
            Log.w(TAG, "Network monitoring could not be registered", error)
        }
        healing.start()
    }

    @Synchronized
    fun stop() {
        healing.stop()
        if (registered) {
            try {
                connectivity.unregisterNetworkCallback(networkCallback)
            } catch (_: Exception) {
                // It may already have been unregistered by the system.
            }
            registered = false
        }
    }

    private fun recordCurrentNetwork(network: Network) {
        val capabilities = connectivity.getNetworkCapabilities(network) ?: return
        memory.recordNetwork(networkType(capabilities))
    }

    private fun networkType(capabilities: NetworkCapabilities): String = when {
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH) -> "bluetooth"
        else -> "other"
    }

    companion object {
        private const val TAG = "SmartCore"
    }
}

/** Stores only coarse network type and aggregate health counters locally. */
private class NetworkMemory(context: Context) {
    private val prefs = context.getSharedPreferences("smart_network_memory", Context.MODE_PRIVATE)

    fun recordNetwork(type: String) {
        val previous = prefs.getString(KEY_NETWORK, null)
        if (previous != type) {
            prefs.edit()
                .putString(KEY_NETWORK, type)
                .putLong(KEY_LAST_CHANGE, System.currentTimeMillis())
                .putInt(KEY_TRANSITIONS, prefs.getInt(KEY_TRANSITIONS, 0) + 1)
                .apply()
        }
    }

    fun recordRecovery(success: Boolean) {
        val key = if (success) KEY_RECOVERY_OK else KEY_RECOVERY_FAILED
        prefs.edit().putInt(key, prefs.getInt(key, 0) + 1).apply()
    }

    companion object {
        private const val KEY_NETWORK = "network_type"
        private const val KEY_LAST_CHANGE = "last_network_change"
        private const val KEY_TRANSITIONS = "network_transitions"
        private const val KEY_RECOVERY_OK = "proxy_recovery_success"
        private const val KEY_RECOVERY_FAILED = "proxy_recovery_failed"
    }
}

/** Restarts a dead local proxy with bounded exponential backoff. */
private class SelfHealingController(
    private val adapter: VpnAdapter,
    private val memory: NetworkMemory
) {
    private val handler = Handler(Looper.getMainLooper())
    private val recovering = AtomicBoolean(false)
    @Volatile private var running = false
    @Volatile private var consecutiveFailures = 0
    @Volatile private var nextAttemptAt = 0L

    private val healthCheck = object : Runnable {
        override fun run() {
            if (!running) return
            if (!adapter.isOn()) attemptRecovery()
            if (running) handler.postDelayed(this, HEALTH_CHECK_INTERVAL_MS)
        }
    }

    fun start() {
        if (running) return
        running = true
        handler.removeCallbacks(healthCheck)
        handler.postDelayed(healthCheck, HEALTH_CHECK_INTERVAL_MS)
    }

    fun stop() {
        running = false
        handler.removeCallbacks(healthCheck)
    }

    private fun attemptRecovery() {
        if (!running || !recovering.compareAndSet(false, true)) return
        val now = SystemClock.elapsedRealtime()
        if (now < nextAttemptAt) {
            recovering.set(false)
            return
        }

        adapter.recover { success ->
            recovering.set(false)
            if (!running) return@recover

            memory.recordRecovery(success)
            if (success) {
                consecutiveFailures = 0
                nextAttemptAt = 0L
                Log.i(TAG, "Local proxy recovered")
            } else {
                consecutiveFailures = (consecutiveFailures + 1).coerceAtMost(MAX_FAILURES)
                val backoff = (BASE_BACKOFF_MS shl (consecutiveFailures - 1))
                    .coerceAtMost(MAX_BACKOFF_MS)
                nextAttemptAt = SystemClock.elapsedRealtime() + backoff
                Log.w(TAG, "Proxy recovery failed; retry delayed")
            }
        }
    }

    companion object {
        private const val TAG = "SelfHealing"
        private const val HEALTH_CHECK_INTERVAL_MS = 15_000L
        private const val BASE_BACKOFF_MS = 5_000L
        private const val MAX_BACKOFF_MS = 120_000L
        private const val MAX_FAILURES = 5
    }
}
