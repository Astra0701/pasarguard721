package dev.mahdisml.webimmortalguards

import dev.mahdisml.webimmortalguards.core.Chayi
import dev.mahdisml.webimmortalguards.net.ShadowsocksUriParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertFalse
import org.junit.Test

class ExampleUnitTest {
    @Test
    fun parsesSip002ShadowsocksUriWithSlashInsideBase64UserInfo() {
        val credentials = "2022-blake3-chacha20-poly1305:e;?Re_+-/Ez5%ph6wL.6"
        val encoded = java.util.Base64.getEncoder().encodeToString(credentials.toByteArray())
        val config = ShadowsocksUriParser.parse("ss://$encoded@192.0.2.10:443#test-node")
        assertEquals("2022-blake3-chacha20-poly1305", config.method)
        assertEquals("e;?Re_+-/Ez5%ph6wL.6", config.password)
        assertEquals("192.0.2.10", config.host)
        assertEquals(443, config.port)
        assertFalse(config.toString().contains("e;?Re_+-/Ez5%ph6wL.6"))
    }

    @Test
    fun chayiRoundTripPreservesUtf8Text() {
        val original = "hello سلام"
        val encrypted = Chayi.encrypt(original, "test-key")
        assertNotNull(encrypted)
        assertEquals(original, Chayi.decrypt(encrypted!!, "test-key"))
    }
}
