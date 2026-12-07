package dev.mahdisml.webimmortalguards.core

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.TimeUnit
import java.util.regex.Pattern
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Lightweight public-channel fetcher.
 *
 * It only downloads public Telegram previews and caches candidate links.
 * It does NOT authenticate to Telegram, execute configs, or claim that a
 * fetched config is safe/working. Xray validation is a separate later stage.
 */
class TelegramHunterWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork() = withContext(Dispatchers.IO) {
        try {
            val discovered = LinkedHashMap<String, String>()
            var checked = 0

            CHANNELS.forEach { channel ->
                if (isStopped) return@withContext Result.success(
                    workDataOf("checked" to checked, "found" to discovered.size)
                )
                val html = fetchPublicPreview(channel)
                if (html != null) {
                    checked++
                    extractCandidates(html).forEach { candidate ->
                        if (!discovered.containsKey(candidate)) {
                            discovered[candidate] = channel
                        }
                    }
                }
            }

            if (checked == 0) return@withContext Result.retry()

            val saved = ConfigCache.merge(applicationContext, discovered)
            ConfigCache.markChecked(applicationContext)
            Result.success(
                workDataOf("checked" to checked, "found" to discovered.size, "saved" to saved)
            )
        } catch (_: Exception) {
            // Keep the previous cache intact. WorkManager can retry transient failures.
            Result.retry()
        }
    }

    private fun fetchPublicPreview(channel: String): String? {
        var connection: HttpURLConnection? = null
        return try {
            connection = URL("https://t.me/s/$channel").openConnection() as HttpURLConnection
            connection.requestMethod = "GET"
            connection.connectTimeout = CONNECT_TIMEOUT_MS
            connection.readTimeout = READ_TIMEOUT_MS
            connection.instanceFollowRedirects = true
            connection.setRequestProperty("User-Agent", "Mozilla/5.0 (Android) SmartRoute/1.0")
            connection.setRequestProperty("Accept", "text/html")
            if (connection.responseCode != HttpURLConnection.HTTP_OK) return null

            connection.inputStream.use { input ->
                val output = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                var total = 0
                while (true) {
                    val count = input.read(buffer)
                    if (count <= 0) break
                    val remaining = MAX_RESPONSE_BYTES - total
                    if (remaining <= 0) break
                    val accepted = minOf(count, remaining)
                    output.write(buffer, 0, accepted)
                    total += accepted
                    if (total >= MAX_RESPONSE_BYTES) break
                }
                output.toString(Charsets.UTF_8.name())
            }
        } catch (_: Exception) {
            null
        } finally {
            connection?.disconnect()
        }
    }

    private fun extractCandidates(html: String): List<String> {
        val decodedHtml = html
            .replace("&amp;", "&")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
        val visibleText = decodedHtml
            .replace(Regex("(?is)<script[^>]*>.*?</script>"), " ")
            .replace(Regex("(?is)<style[^>]*>.*?</style>"), " ")
            .replace(Regex("(?s)<[^>]+>"), " ")
        // Scan markup as well as visible text so config links in href attributes are retained.
        val matcher = CONFIG_PATTERN.matcher("$decodedHtml $visibleText")
        val results = LinkedHashSet<String>()
        while (matcher.find() && results.size < MAX_CONFIGS_PER_CHANNEL) {
            val value = matcher.group().trimEnd('.', ',', ';', ')', ']', '}', '"', '\'')
            if (value.length in MIN_CONFIG_LENGTH..MAX_CONFIG_LENGTH) {
                results.add(value)
            }
        }
        return results.toList()
    }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 8_000
        private const val READ_TIMEOUT_MS = 8_000
        private const val MAX_RESPONSE_BYTES = 256 * 1024
        private const val MAX_CONFIGS_PER_CHANNEL = 30
        private const val MIN_CONFIG_LENGTH = 16
        private const val MAX_CONFIG_LENGTH = 2_048

        private val CHANNELS = listOf(
            "abc_vpn_configs",
            "V2RayRootFree",
            "configshere",
            "oneclickvpnkeys"
        )

        private val CONFIG_PATTERN = Pattern.compile(
            """(?i)\b(?:vless|vmess|trojan|ss)://[^\s<>"']+"""
        )
    }
}

/** Small private cache; old candidates expire after 48 hours. */
internal object ConfigCache {
    private const val PREFS = "smartroute_config_cache"
    private const val KEY_ITEMS = "items"
    private const val KEY_LAST_CHECK = "last_check"
    private const val MAX_CACHED_CONFIGS = 60
    private const val MAX_AGE_MS = 48L * 60L * 60L * 1000L

    @Synchronized
    fun merge(context: Context, discovered: Map<String, String>): Int {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        val merged = LinkedHashMap<String, JSONObject>()

        val old = runCatching { JSONArray(prefs.getString(KEY_ITEMS, "[]")) }.getOrNull()
        if (old != null) {
            for (index in 0 until old.length()) {
                val item = old.optJSONObject(index) ?: continue
                val uri = item.optString("uri")
                val timestamp = item.optLong("fetchedAt", 0L)
                if (uri.isNotBlank() && now - timestamp <= MAX_AGE_MS) {
                    merged[uri] = item
                }
            }
        }

        discovered.forEach { (uri, source) ->
            merged.remove(uri)
            merged[uri] = JSONObject()
                .put("uri", uri)
                .put("source", source)
                .put("fetchedAt", now)
        }

        val output = JSONArray()
        merged.values.toList().takeLast(MAX_CACHED_CONFIGS).forEach { item -> output.put(item) }
        prefs.edit().putString(KEY_ITEMS, output.toString()).apply()
        return output.length()
    }

    @Synchronized
    fun getCandidates(context: Context): List<String> {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val now = System.currentTimeMillis()
        val items = runCatching { JSONArray(prefs.getString(KEY_ITEMS, "[]")) }.getOrNull()
            ?: return emptyList()
        val candidates = ArrayList<Pair<Long, String>>()
        for (index in 0 until items.length()) {
            val item = items.optJSONObject(index) ?: continue
            val uri = item.optString("uri")
            val fetchedAt = item.optLong("fetchedAt", 0L)
            if (uri.isNotBlank() && now - fetchedAt in 0..MAX_AGE_MS) {
                candidates += fetchedAt to uri
            }
        }
        return candidates.sortedByDescending { it.first }.map { it.second }
    }

    fun markChecked(context: Context) {
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putLong(KEY_LAST_CHECK, System.currentTimeMillis()).apply()
    }
}

/** Schedules a short refresh on app launch and a low-frequency background refresh. */
object TelegramHunterScheduler {
    private const val PERIODIC_WORK = "smartroute_telegram_periodic"
    private const val LAUNCH_WORK = "smartroute_telegram_launch"

    fun schedule(context: Context) {
        val appContext = context.applicationContext
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()

        val periodic = PeriodicWorkRequestBuilder<TelegramHunterWorker>(6, TimeUnit.HOURS)
            .setConstraints(constraints)
            .build()
        WorkManager.getInstance(appContext).enqueueUniquePeriodicWork(
            PERIODIC_WORK,
            ExistingPeriodicWorkPolicy.KEEP,
            periodic
        )

        val launchRefresh = OneTimeWorkRequestBuilder<TelegramHunterWorker>()
            .setConstraints(constraints)
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 30, TimeUnit.SECONDS)
            .build()
        WorkManager.getInstance(appContext).enqueueUniqueWork(
            LAUNCH_WORK,
            ExistingWorkPolicy.KEEP,
            launchRefresh
        )
    }
}
