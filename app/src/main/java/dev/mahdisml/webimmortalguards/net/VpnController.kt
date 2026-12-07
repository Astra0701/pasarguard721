package dev.mahdisml.webimmortalguards.net

import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import dev.mahdisml.webimmortalguards.Strings.start_action
import dev.mahdisml.webimmortalguards.Strings.stop_action

class VpnController(private val ctx: Context) {
    fun startVpn() {
        val intent = Intent(ctx, VpnService::class.java).apply { action = start_action }
        ContextCompat.startForegroundService(ctx, intent)
    }

    fun endVpn() {
        val intent = Intent(ctx, VpnService::class.java).apply { action = stop_action }
        ContextCompat.startForegroundService(ctx, intent)
    }

    fun isOn(): Boolean = VpnService.isServiceRunning()
}