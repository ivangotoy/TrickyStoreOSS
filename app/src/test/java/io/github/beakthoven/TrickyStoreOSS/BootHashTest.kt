/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import android.os.SystemProperties
import java.lang.invoke.MethodHandles
import java.lang.invoke.MethodType
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test

/**
 * The verified boot hash put into generated and hacked attestations. setupBootHash picks the property, else the
 * TEE's hash, else a random one, and writes the pick to ro.boot.vbmeta.digest; when that property is already set to
 * something other than a 64-hex digest the write is refused (the stand-in's set() changes nothing), and the
 * certificate builders must still get the pick instead of null (DEROctetString(null) throws).
 * The accessor is looked up by reflection so a tree without it fails here instead of not compiling.
 */
class BootHashTest {
    // a method handle resolves only this getter (getMethod would resolve every public signature of AndroidUtils,
    // some of which name hidden framework types absent from unit tests)
    private fun bootHash(): ByteArray? {
        val getter = try {
            MethodHandles.publicLookup().findVirtual(AndroidUtils::class.java, "getBootHash", MethodType.methodType(ByteArray::class.java))
        } catch (e: NoSuchMethodException) {
            throw AssertionError("AndroidUtils.bootHash is missing")
        }
        return getter.invokeWithArguments(AndroidUtils) as ByteArray?
    }

    private fun cacheProbe(verifiedBootHash: ByteArray?) {
        val data = verifiedBootHash?.let { AttestUtils.AttestationData(null, it, null, null, null, null) }
        val status = if (data != null) AttestUtils.ProbeStatus.AVAILABLE else AttestUtils.ProbeStatus.UNAVAILABLE
        AttestUtils::class.java.getDeclaredField("cachedProbeResult").apply { isAccessible = true }
            .set(null, AttestUtils.ProbeResult(status, data))
    }

    @After
    fun reset() {
        SystemProperties.values.clear()
        AttestUtils::class.java.getDeclaredField("cachedProbeResult").apply { isAccessible = true }.set(null, null)
        runCatching { AndroidUtils::class.java.getDeclaredField("chosenBootHash").apply { isAccessible = true }.set(AndroidUtils, null) }
    }

    @Test
    fun refusedPropertyWriteStillGivesTheTeeHash() {
        val tee = ByteArray(32) { (it + 1).toByte() }
        SystemProperties.values["ro.boot.vbmeta.digest"] = "ab".repeat(64) // a 128-hex digest, not replaceable
        cacheProbe(tee)
        AndroidUtils.setupBootHash()
        assertArrayEquals(tee, bootHash())
    }

    @Test
    fun noPropertyAndNoTeeHashGivesOneStableRandomHash() {
        cacheProbe(null)
        AndroidUtils.setupBootHash()
        val first = bootHash()
        assertNotNull("no boot hash", first)
        assertEquals(32, first!!.size)
        assertArrayEquals("boot hash changed between reads", first, bootHash())
    }

    @Test
    fun validPropertyWins() {
        SystemProperties.values["ro.boot.vbmeta.digest"] = "0f".repeat(32)
        cacheProbe(ByteArray(32) { 7 })
        AndroidUtils.setupBootHash()
        assertArrayEquals(ByteArray(32) { 0x0f }, bootHash())
    }
}
