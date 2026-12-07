/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import android.os.Build
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.util.concurrent.atomic.AtomicBoolean
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * F39 (910d472): while the probe result is UNAVAILABLE a re-probe is due 30 s after the last
 * UNAVAILABLE result, doubling per attempt, for six attempts; 178725e: never before keystore2.
 * Members are looked up by reflection so a tree without them fails here instead of not compiling.
 */
class AttestUtilsTest {
    private fun method(name: String, vararg types: Class<*>): Method =
        runCatching { AttestUtils::class.java.getMethod(name, *types) }.getOrNull()
            ?: throw AssertionError("AttestUtils.$name is missing")

    private fun field(name: String) = AttestUtils::class.java.getDeclaredField(name).apply { isAccessible = true }

    // the app/src/test stand-ins for android.os.Build (settable SDK_INT) and android.os.SystemClock
    // (settable clock); reflection fails loudly if android.jar's classes were loaded instead
    private fun setSdkInt(value: Int) = Class.forName("android.os.Build\$VERSION").getField("SDK_INT").setInt(null, value)
    private fun setClock(ms: Long) = Class.forName("android.os.SystemClock").getField("now").setLong(null, ms)
    private val running get() = field("reprobeRunning").get(null) as AtomicBoolean
    private val attempts get() = field("reprobeAttempts").getInt(null)

    private fun awaitAttemptEnd() {
        val deadline = System.nanoTime() + 10_000_000_000L
        while (running.get()) {
            if (System.nanoTime() > deadline) throw AssertionError("re-probe thread still running after 10 s")
            Thread.sleep(10)
        }
    }

    @After
    fun resetProbeState() {
        awaitAttemptEnd()
        setSdkInt(0)
        setClock(0)
        field("reprobeAttempts").setInt(null, 0)
        field("unavailableSinceMs").setLong(null, 0)
        field("cachedProbeResult").set(null, null)
    }

    @Test
    fun reprobeBackOffDoublesFromThirtySecondsForSixAttempts() {
        val due = method("reprobeDue", Int::class.javaPrimitiveType!!, Long::class.javaPrimitiveType!!)
        fun due(attempt: Int, elapsedMs: Long) = due.invoke(AttestUtils, attempt, elapsedMs) as Boolean
        for (attempt in 0 until 6) {
            val wait = 30_000L shl attempt
            assertFalse("attempt $attempt due after ${wait - 1} ms", due(attempt, wait - 1))
            assertTrue("attempt $attempt not due after $wait ms", due(attempt, wait))
        }
        assertFalse("a seventh attempt is due", due(6, Long.MAX_VALUE))
        assertFalse("a negative attempt is due", due(-1, Long.MAX_VALUE))
    }

    @Test
    fun noReprobeBeforeKeystore2() {
        // SDK_INT 0 (the stand-in's default) is a pre-keystore2 level, where the legacy probe would
        // re-install the keystore provider; the first attempt is due, so only the gate stops it
        setSdkInt(0)
        assertTrue(Build.VERSION.SDK_INT < Build.VERSION_CODES.S)
        val request = method("requestReprobe")
        field("cachedProbeResult").set(null, AttestUtils.ProbeResult(AttestUtils.ProbeStatus.UNAVAILABLE))
        field("unavailableSinceMs").setLong(null, 1_000L)
        setClock(1_000L + 30_000L)
        try {
            request.invoke(AttestUtils)
        } catch (e: InvocationTargetException) {
            fail("requestReprobe threw: ${e.cause}")
        }
        assertEquals("a re-probe attempt was counted", 0, attempts)
        assertFalse("a re-probe is running", running.get())
    }

    /**
     * 910d472 on keystore2: no attempt before the back-off, while another attempt holds the flag, or once the
     * result is final; a due request starts exactly one background attempt, whose failure (here the
     * ServiceManager stand-in has no services, so the probe throws) restarts the back-off at its end and frees the flag; the
     * next attempt waits twice as long.
     */
    @Test
    fun reprobeOnKeystore2RunsOneAttemptPerBackOff() {
        setSdkInt(Build.VERSION_CODES.S)
        val request = method("requestReprobe")
        fun request() = try {
            request.invoke(AttestUtils)
        } catch (e: InvocationTargetException) {
            throw AssertionError("requestReprobe threw on the calling thread: ${e.cause}")
        }
        val unavailable = AttestUtils.ProbeResult(AttestUtils.ProbeStatus.UNAVAILABLE)
        field("cachedProbeResult").set(null, unavailable)
        field("unavailableSinceMs").setLong(null, 1_000L)

        setClock(1_000L + 29_999L)
        request()
        assertEquals("attempt started before the 30 s back-off", 0, attempts)

        setClock(1_000L + 30_000L)
        running.set(true)
        request()
        assertEquals("attempt started while another one holds the flag", 0, attempts)
        running.set(false)

        field("cachedProbeResult").set(null, AttestUtils.ProbeResult(AttestUtils.ProbeStatus.FAILED))
        request()
        assertEquals("attempt started after a final result", 0, attempts)
        field("cachedProbeResult").set(null, unavailable)

        request()
        assertEquals("due request did not start one attempt", 1, attempts)
        awaitAttemptEnd()
        val failure = android.util.Log.lines.firstOrNull { it.contains("Attestation re-probe 1 failed") }
        assertTrue("attempt did not end in the thread's failure path: ${android.util.Log.lines}", failure != null)
        assertEquals("failed attempt did not restart the back-off at its end", 31_000L, field("unavailableSinceMs").getLong(null))
        assertEquals(AttestUtils.ProbeStatus.UNAVAILABLE, (field("cachedProbeResult").get(null) as AttestUtils.ProbeResult).status)

        setClock(31_000L + 59_999L)
        request()
        assertEquals("second attempt started before the 60 s back-off", 1, attempts)
        setClock(31_000L + 60_000L)
        request()
        assertEquals("second attempt not started when due", 2, attempts)
        awaitAttemptEnd()
    }
}
