package dev.mahdisml.webimmortalguards.net

import android.content.Context
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import org.json.JSONObject
import java.io.File
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Runs Xray as a local SOCKS5 server, then attaches Hev tun2socks to the
 * Android VpnService TUN descriptor. The app deliberately uses reflection for
 * libXray/Hev bindings so source compilation remains possible without local
 * binary artifacts; CI supplies checksum-pinned official AARs.
 */
internal class XrayHevTunnel(
    private val context: Context,
    private val vpnService: VpnService,
    private val tun: ParcelFileDescriptor,
    private val config: ShadowsocksConfig
) {
    private val xray = XrayCoreBridge(vpnService)
    private val hev = HevTunnelBridge(context)

    fun start(): Boolean {
        return try {
            xray.start(config)
            if (!waitForSocks(5_000L)) {
                throw IllegalStateException("Xray SOCKS listener did not become ready")
            }
            if (!hev.start(tun, SOCKS_PORT)) {
                throw IllegalStateException("Hev tun2socks failed to start")
            }
            true
        } catch (error: Exception) {
            Log.e(TAG, "Xray/Hev startup failed", error)
            stop()
            false
        }
    }

    fun stop() {
        hev.stop()
        xray.stop()
    }

    fun isRunning(): Boolean = xray.isRunning() && hev.isRunning()

    private fun waitForSocks(timeoutMs: Long): Boolean {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            try {
                Socket().use { it.connect(InetSocketAddress(LOOPBACK, SOCKS_PORT), 250) }
                return true
            } catch (_: Exception) {
                Thread.sleep(100)
            }
        }
        return false
    }

    companion object {
        private const val TAG = "XrayHevTunnel"
        private const val LOOPBACK = "127.0.0.1"
        const val SOCKS_PORT = 10808
    }
}

private class XrayCoreBridge(private val vpnService: VpnService) {
    private var libClass: Class<*>? = null
    private var controllerProxy: Any? = null

    fun start(config: ShadowsocksConfig) {
        val api = apiClass()
        registerSocketProtection(api)
        setDns(api)

        val server = JSONObject()
            .put("address", config.host)
            .put("port", config.port)
            .put("method", config.method)
            .put("password", config.password)
        val inbound = JSONObject()
            .put("listen", "127.0.0.1")
            .put("port", XrayHevTunnel.SOCKS_PORT)
            .put("protocol", "socks")
            .put("settings", JSONObject().put("auth", "noauth").put("udp", true).put("ip", "127.0.0.1"))
            .put("tag", "local-socks")
        val outbound = JSONObject()
            .put("protocol", "shadowsocks")
            .put("settings", JSONObject().put("servers", org.json.JSONArray().put(server)))
            .put("tag", "proxy")
        val direct = JSONObject()
            .put("protocol", "freedom")
            .put("tag", "direct")
        val xrayJson = JSONObject()
            .put("log", JSONObject().put("loglevel", "warning"))
            .put("inbounds", org.json.JSONArray().put(inbound))
            .put("outbounds", org.json.JSONArray().put(outbound).put(direct))
            .toString()

        val request = JSONObject()
            .put("apiVersion", 3)
            .put("method", "runXray")
            .put("payload", JSONObject().put("xrayJson", xrayJson))
            .toString()
        val response = invoke(api, request)
        require(JSONObject(response).optBoolean("success", false)) {
            "libXray rejected the runtime configuration"
        }
    }

    fun stop() {
        val api = runCatching { apiClass() }.getOrNull() ?: return
        runCatching {
            invoke(
                api,
                JSONObject().put("apiVersion", 3).put("method", "stopXray")
                    .put("payload", JSONObject()).toString()
            )
        }
        runCatching {
            api.methods.firstOrNull { it.name.equals("resetDNS", true) && it.parameterCount == 0 }
                ?.invoke(null)
        }
    }

    fun isRunning(): Boolean {
        val api = runCatching { apiClass() }.getOrNull() ?: return false
        return runCatching {
            val response = invoke(
                api,
                JSONObject().put("apiVersion", 3).put("method", "getXrayState")
                    .put("payload", JSONObject()).toString()
            )
            JSONObject(response).optJSONObject("data")?.optBoolean("running", false) == true
        }.getOrDefault(false)
    }

    private fun apiClass(): Class<*> {
        libClass?.let { return it }
        val candidates = listOf("libXray.LibXray", "libxray.LibXray", "com.xtls.libXray.LibXray")
        val found = candidates.firstNotNullOfOrNull { name ->
            runCatching { Class.forName(name) }.getOrNull()
        } ?: throw IllegalStateException("libXray Android AAR is missing or has an unknown binding package")
        libClass = found
        return found
    }

    private fun registerSocketProtection(api: Class<*>) {
        val method = api.methods.firstOrNull {
            it.name.equals("registerDialerController", true) && it.parameterCount == 1
        } ?: throw IllegalStateException("libXray socket-protection API is unavailable")
        val contract = method.parameterTypes[0]
        require(contract.isInterface) { "Unexpected libXray dialer-controller contract" }
        val handler = InvocationHandler { _, called, args ->
            when {
                called.name.equals("protectFd", true) ->
                    vpnService.protect((args?.getOrNull(0) as? Int) ?: -1)
                called.name == "toString" -> "SmartRouteSocketProtector"
                called.name == "hashCode" -> System.identityHashCode(this)
                called.name == "equals" -> false
                else -> null
            }
        }
        controllerProxy = Proxy.newProxyInstance(contract.classLoader, arrayOf(contract), handler)
        method.invoke(null, controllerProxy)
    }

    private fun setDns(api: Class<*>) {
        val method = api.methods.firstOrNull {
            it.name.equals("setDNS", true) && it.parameterCount == 2 &&
                it.parameterTypes[1] == String::class.java
        } ?: return
        val controllerType = method.parameterTypes[0]
        val proxy = controllerProxy ?: Proxy.newProxyInstance(
            controllerType.classLoader,
            arrayOf(controllerType),
            InvocationHandler { _, called, args ->
                if (called.name.equals("protectFd", true))
                    vpnService.protect((args?.getOrNull(0) as? Int) ?: -1)
                else null
            }
        )
        method.invoke(null, proxy, "1.1.1.1:53")
    }

    private fun invoke(api: Class<*>, request: String): String {
        val method = api.methods.firstOrNull {
            it.name.equals("invoke", true) && it.parameterCount == 1 &&
                it.parameterTypes[0] == String::class.java
        } ?: throw IllegalStateException("libXray Invoke API is unavailable")
        return method.invoke(null, request) as? String
            ?: throw IllegalStateException("libXray returned an empty response")
    }
}

private class HevTunnelBridge(context: Context) {
    private val appContext = context.applicationContext
    private val serviceClass by lazy {
        Class.forName("hev.htproxy.TProxyService")
    }

    fun start(tun: ParcelFileDescriptor, socksPort: Int): Boolean {
        val configFile = File(appContext.cacheDir, "smartroute-hev.yml")
        configFile.writeText(
            """
            tunnel:
              mtu: 1500
              ipv4: 198.18.0.1
              ipv6: 'fc00::1'
              icmp: 'off'
            socks5:
              address: '127.0.0.1'
              port: $socksPort
              udp: 'udp'
            mapdns:
              address: 198.18.0.2
              port: 53
              network: 198.18.0.0
              netmask: 255.255.255.0
              cache-size: 2048
            misc:
              task-stack-size: 49152
              tcp-buffer-size: 16384
              max-session-count: 512
              connect-timeout: 10000
              udp-read-write-timeout: 60000
              log-level: error
            """.trimIndent(),
            Charsets.UTF_8
        )
        val method = serviceClass.getMethod(
            "TProxyStartService", String::class.java, Int::class.javaPrimitiveType
        )
        return method.invoke(null, configFile.absolutePath, tun.fd) as? Boolean == true
    }

    fun stop() {
        runCatching { serviceClass.getMethod("TProxyStopService").invoke(null) }
    }

    fun isRunning(): Boolean = runCatching {
        serviceClass.getMethod("TProxyIsRunning").invoke(null) as? Boolean == true
    }.getOrDefault(false)
}
