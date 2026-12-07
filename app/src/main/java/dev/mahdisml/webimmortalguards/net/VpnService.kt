package dev.mahdisml.webimmortalguards.net

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.PendingIntent.FLAG_IMMUTABLE
import android.app.PendingIntent.FLAG_UPDATE_CURRENT
import android.content.Intent
import android.graphics.BitmapFactory
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import dev.mahdisml.webimmortalguards.MainActivity
import dev.mahdisml.webimmortalguards.R
import dev.mahdisml.webimmortalguards.Strings.app_name
import dev.mahdisml.webimmortalguards.Strings.channel_id
import dev.mahdisml.webimmortalguards.Strings.home_text_on
import dev.mahdisml.webimmortalguards.Strings.package_name
import dev.mahdisml.webimmortalguards.Strings.start_action
import dev.mahdisml.webimmortalguards.Strings.stop_action
import dev.mahdisml.webimmortalguards.core.ConfigCache
import dev.mahdisml.webimmortalguards.core.SmartCoreEngine
import java.io.IOException

class VpnService : android.net.VpnService() {
    private val vpnAdapter by lazy { VpnAdapter(applicationContext) }
    private var vpnInterface: ParcelFileDescriptor? = null
    private var starting = false
    private var generation = 0
    private var smartCoreEngine: SmartCoreEngine? = null

    override fun onCreate() {
        super.onCreate()
        activeInstance = this
    }

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            stop_action -> stopVpn()
            start_action, null -> startVpn()
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopVpn()
        if (activeInstance === this) activeInstance = null
        super.onDestroy()
    }

    private fun startVpn() {
        if (vpnInterface != null || starting) return
        starting = true
        val currentGeneration = ++generation
        try {
            val configUri = ConfigCache.getCandidates(this)
                .firstOrNull { it.startsWith("ss://", ignoreCase = true) }
                ?: throw IllegalStateException("No cached Shadowsocks config is available yet")

            val channel = NotificationChannel(
                channel_id, app_name, NotificationManager.IMPORTANCE_LOW
            )
            (getSystemService(NOTIFICATION_SERVICE) as NotificationManager)
                .createNotificationChannel(channel)

            val launchIntent = packageManager.getLaunchIntentForPackage(package_name)
                ?: Intent(this, MainActivity::class.java)
            val pendingIntent = PendingIntent.getActivity(
                this, 0, launchIntent, FLAG_IMMUTABLE or FLAG_UPDATE_CURRENT
            )
            val notification = NotificationCompat.Builder(this, channel_id)
                .setContentTitle(app_name)
                .setSmallIcon(R.drawable.notification_logo)
                .setLargeIcon(BitmapFactory.decodeResource(resources, R.drawable.notification_logo))
                .setContentText(home_text_on)
                .setContentIntent(pendingIntent)
                .setOngoing(true)
                .build()
            startForeground(1, notification)

            val builder = Builder()
                .setSession(app_name)
                .setBlocking(false)
                .setMtu(1500)
                .setUnderlyingNetworks(null)
                .setMetered(false)
                .addDisallowedApplication(package_name)
                .addAddress("198.18.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addAddress("fc00::1", 126)
                .addRoute("::", 0)
                .addDnsServer("198.18.0.2")

            val established = builder.establish()
                ?: throw IllegalStateException("VpnService.Builder.establish() returned null")
            vpnInterface = established

            vpnAdapter.start(established, configUri) { ready ->
                if (currentGeneration != generation || !starting) return@start
                if (!ready) {
                    Log.e("Sml", "Xray/Hev pipeline failed to start")
                    failStart()
                    return@start
                }
                starting = false
                smartCoreEngine = SmartCoreEngine(this@VpnService, vpnAdapter).also { it.start() }
                Log.i("Sml", "Xray SOCKS and Hev TUN pipeline started")
            }
        } catch (error: Exception) {
            Log.e("Sml", "Unable to start VPN service", error)
            failStart()
        }
    }

    private fun failStart() {
        generation++
        starting = false
        smartCoreEngine?.stop()
        smartCoreEngine = null
        vpnAdapter.stop()
        closeVpnInterface()
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) { }
        stopSelf()
    }

    private fun stopVpn() {
        generation++
        starting = false
        smartCoreEngine?.stop()
        smartCoreEngine = null
        vpnAdapter.stop()
        closeVpnInterface()
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) { }
        stopSelf()
    }

    private fun closeVpnInterface() {
        try {
            vpnInterface?.close()
        } catch (error: IOException) {
            Log.w("Sml", "Failed to close VPN interface", error)
        } finally {
            vpnInterface = null
        }
    }

    fun isOn(): Boolean = vpnInterface != null && vpnAdapter.isOn()

    companion object {
        @Volatile
        private var activeInstance: VpnService? = null

        fun isServiceRunning(): Boolean = activeInstance?.isOn() == true
    }
}
