package dev.mahdisml.webimmortalguards

import dev.mahdisml.webimmortalguards.core.Chayi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

class ExampleUnitTest {
    @Test
    fun chayiRoundTripPreservesUtf8Text() {
        val original = "hello سلام"
        val encrypted = Chayi.encrypt(original, "test-key")
        assertNotNull(encrypted)
        assertEquals(original, Chayi.decrypt(encrypted!!, "test-key"))
    }
}
