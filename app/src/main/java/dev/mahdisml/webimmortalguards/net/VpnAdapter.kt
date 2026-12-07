package dev.mahdisml.webimmortalguards.net

import com.chaquo.python.PyObject
import com.chaquo.python.Python
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicInteger

/**
 * Owns the Python proxy lifecycle. Python binds its listening socket before
 * reporting success, so the VPN is never established against a missing proxy.
 */
class VpnAdapter {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var module: PyObject? = null
    @Volatile private var started = false
    private val lifecycleGeneration = AtomicInteger(0)

    fun start(onReady: (Boolean) -> Unit) {
        if (started) {
            onReady(isOn())
            return
        }
        val generation = lifecycleGeneration.incrementAndGet()
        scope.launch {
            val success = try {
                val py = Python.getInstance().getModule("smlwb")
                val result = py.callAttr("start")
                val running = result?.toBoolean() == true && py.callAttr("is_running").toBoolean()
                if (running && lifecycleGeneration.get() == generation) {
                    module = py
                    started = true
                    true
                } else {
                    if (running) py.callAttr("stop")
                    false
                }
            } catch (_: Exception) {
                false
            }
            withContext(Dispatchers.Main) { onReady(success) }
        }
    }


    /**
     * Restarts only the local proxy when its listener has died. The Android VPN
     * interface is left intact, avoiding an unnecessary disconnect.
     */
    fun recover(onReady: (Boolean) -> Unit) {
        if (isOn()) {
            onReady(true)
            return
        }
        val generation = lifecycleGeneration.incrementAndGet()
        scope.launch {
            val success = try {
                val previous = module
                module = null
                started = false
                try {
                    previous?.callAttr("stop")
                } catch (_: Exception) { }

                val py = Python.getInstance().getModule("smlwb")
                val result = py.callAttr("start")
                val running = result?.toBoolean() == true && py.callAttr("is_running").toBoolean()
                if (running && lifecycleGeneration.get() == generation) {
                    module = py
                    started = true
                    true
                } else {
                    if (running) py.callAttr("stop")
                    false
                }
            } catch (_: Exception) {
                false
            }
            withContext(Dispatchers.Main) { onReady(success) }
        }
    }

    fun stop() {
        lifecycleGeneration.incrementAndGet()
        val py = module
        module = null
        started = false
        scope.launch {
            try {
                py?.callAttr("stop")
            } catch (_: Exception) {
                // The service still closes the Android VPN interface independently.
            }
        }
    }

    fun isOn(): Boolean {
        val py = module ?: return false
        return try {
            started && py.callAttr("is_running").toBoolean()
        } catch (_: Exception) {
            false
        }
    }

    fun release() {
        // Invalidate any in-flight start and let stop() finish on the IO scope.
        stop()
    }
}
