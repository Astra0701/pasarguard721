package dev.mahdisml.webimmortalguards.net

import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * Parses SIP002 Shadowsocks share links. Credentials are sensitive and are never logged.
 */
class ShadowsocksConfig internal constructor(
    val method: String,
    val password: String,
    val host: String,
    val port: Int,
    val name: String?
) {
    override fun toString(): String =
        "ShadowsocksConfig(method=$method, host=$host, port=$port, name=$name, password=<redacted>)"
}

object ShadowsocksUriParser {
    fun parse(link: String): ShadowsocksConfig {
        require(link.startsWith("ss://", ignoreCase = true)) { "Not a Shadowsocks URI" }
        val withoutScheme = link.substringAfter("://")
        val fragmentFree = withoutScheme.substringBefore('#').substringBefore('?')
        val authority = fragmentFree.substringBefore('/')
        require(authority.isNotBlank()) { "Missing Shadowsocks authority" }

        val at = authority.lastIndexOf('@')
        require(at > 0 && at < authority.lastIndex) {
            "Expected SIP002 user-info followed by @host:port"
        }
        val userInfo = percentDecode(authority.substring(0, at))
        val endpoint = authority.substring(at + 1)
        val credentials = decodeUserInfo(userInfo)
        val separator = credentials.indexOf(':')
        require(separator > 0 && separator < credentials.lastIndex) {
            "Invalid Shadowsocks method/password"
        }

        val method = credentials.substring(0, separator).trim()
        val password = credentials.substring(separator + 1)
        require(method.isNotEmpty() && password.isNotEmpty()) { "Empty method or password" }

        val host: String
        val portText: String
        if (endpoint.startsWith("[")) {
            val close = endpoint.indexOf(']')
            require(close > 1 && endpoint.getOrNull(close + 1) == ':') {
                "Invalid IPv6 endpoint"
            }
            host = endpoint.substring(1, close)
            portText = endpoint.substring(close + 2)
        } else {
            val colon = endpoint.lastIndexOf(':')
            require(colon > 0) { "Missing server port" }
            host = endpoint.substring(0, colon)
            portText = endpoint.substring(colon + 1)
        }

        val port = portText.toIntOrNull()
        require(host.isNotBlank() && port != null && port in 1..65535) {
            "Invalid Shadowsocks server endpoint"
        }
        val name = link.substringAfter('#', "").takeIf { it.isNotBlank() }
            ?.let { runCatching { URLDecoder.decode(it, "UTF-8") }.getOrDefault(it) }
        return ShadowsocksConfig(method, password, host, port, name)
    }

    private fun decodeUserInfo(value: String): String {
        val normalized = value.replace('-', '+').replace('_', '/')
        val padded = normalized + "=".repeat((4 - normalized.length % 4) % 4)
        val decoded = try {
            java.util.Base64.getDecoder().decode(padded)
        } catch (e: IllegalArgumentException) {
            throw IllegalArgumentException("Invalid Base64 Shadowsocks credentials", e)
        }
        return String(decoded, StandardCharsets.UTF_8)
    }

    private fun percentDecode(value: String): String =
        URLDecoder.decode(value.replace("+", "%2B"), "UTF-8")
}
