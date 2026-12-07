/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import android.hardware.security.keymint.KeyParameter
import android.os.Build
import android.os.IBinder
import android.os.ServiceManager
import android.os.ServiceSpecificException
import android.system.keystore2.IKeystoreSecurityLevel
import android.system.keystore2.IKeystoreService
import android.system.keystore2.KeyDescriptor
import android.system.keystore2.KeyMetadata
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.util.Collections
import java.util.Date
import java.util.concurrent.atomic.AtomicBoolean
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * F39 (910d472): a keystore2 re-probe that reaches a final result (AVAILABLE, or a non-transient service error)
 * replaces the cached UNAVAILABLE one, and always deletes its probe key; a transient service error keeps the
 * result UNAVAILABLE and restarts the back-off. keystore2 is the ServiceManager and AIDL stand-ins.
 */
class AttestReprobeResultTest {
    private companion object {
        const val AAID_PROVIDER = "sec_key_att_app_id_provider"
        const val KEYSTORE_SERVICE = "android.system.keystore2.IKeystoreService/default"
        const val SYSTEM_ERROR = 4 // ResponseCode
        const val OUT_OF_KEYS_PERMANENT_ERROR = 26 // ResponseCode
        const val OS_VERSION = 150000
        val BOOT_KEY = ByteArray(32) { 0x11 }
        val BOOT_HASH = ByteArray(32) { 0x22 }
        val MODULE_HASH = ByteArray(32) { 0x33 }
    }

    private val generated = Collections.synchronizedList(mutableListOf<KeyDescriptor>())
    private val deleted = Collections.synchronizedList(mutableListOf<KeyDescriptor>())

    private fun field(name: String) = AttestUtils::class.java.getDeclaredField(name).apply { isAccessible = true }
    private val running get() = field("reprobeRunning").get(null) as AtomicBoolean
    private val cached get() = field("cachedProbeResult").get(null) as AttestUtils.ProbeResult?
    private fun setSdkInt(value: Int) = Class.forName("android.os.Build\$VERSION").getField("SDK_INT").setInt(null, value)
    private fun setClock(ms: Long) = Class.forName("android.os.SystemClock").getField("now").setLong(null, ms)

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
        ServiceManager.services = null
        setSdkInt(0)
        setClock(0)
        field("reprobeAttempts").setInt(null, 0)
        field("unavailableSinceMs").setLong(null, 0)
        field("cachedProbeResult").set(null, null)
    }

    private inline fun <reified T> proxy(crossinline call: (String, Array<out Any?>?) -> Any?): T =
        Proxy.newProxyInstance(T::class.java.classLoader, arrayOf(T::class.java)) { self, method, args ->
            when (method.name) {
                "equals" -> self === args?.get(0)
                "hashCode" -> System.identityHashCode(self)
                "toString" -> T::class.java.simpleName
                else -> call(method.name, args)
            }
        } as T

    private fun attestationCertificate(challenge: ByteArray): ByteArray {
        val rootOfTrust = DERSequence(
            arrayOf<ASN1Encodable>(DEROctetString(BOOT_KEY), ASN1Boolean.TRUE, ASN1Enumerated(0), DEROctetString(BOOT_HASH)),
        )
        val hardwareEnforced = DERSequence(
            arrayOf<ASN1Encodable>(DERTaggedObject(true, 704, rootOfTrust), DERTaggedObject(true, 705, ASN1Integer(OS_VERSION.toLong()))),
        )
        val softwareEnforced = DERSequence(arrayOf<ASN1Encodable>(DERTaggedObject(true, 724, DEROctetString(MODULE_HASH))))
        val description = DERSequence(
            arrayOf<ASN1Encodable>(
                ASN1Integer(300), ASN1Enumerated(1), ASN1Integer(300), ASN1Enumerated(1),
                DEROctetString(challenge), DEROctetString(ByteArray(0)), softwareEnforced, hardwareEnforced,
            ),
        )
        val pair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val name = X500Name("CN=probe test")
        val builder = JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(0), Date(4_000_000_000_000L), name, pair.public)
            .addExtension(ATTESTATION_OID, false, description)
        return builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private)).encoded
    }

    private fun installKeystore(generateKey: (Array<KeyParameter>) -> KeyMetadata) {
        val securityLevel = proxy<IKeystoreSecurityLevel> { name, args ->
            when (name) {
                "generateKey" -> {
                    generated += args!![0] as KeyDescriptor
                    @Suppress("UNCHECKED_CAST")
                    generateKey(args[2] as Array<KeyParameter>)
                }
                else -> null
            }
        }
        lateinit var service: IKeystoreService
        val binder = proxy<IBinder> { name, _ -> if (name == "queryLocalInterface") service else null }
        service = proxy { name, args ->
            when (name) {
                "getSecurityLevel" -> securityLevel
                "deleteKey" -> deleted += args!![0] as KeyDescriptor
                "asBinder" -> binder
                else -> null
            }
        }
        val provider = proxy<IBinder> { _, _ -> null }
        ServiceManager.services = mapOf(AAID_PROVIDER to provider, KEYSTORE_SERVICE to binder)
    }

    private fun reprobe(): AttestUtils.ProbeResult? {
        setSdkInt(Build.VERSION_CODES.S)
        field("cachedProbeResult").set(null, AttestUtils.ProbeResult(AttestUtils.ProbeStatus.UNAVAILABLE))
        field("unavailableSinceMs").setLong(null, 1_000L)
        setClock(1_000L + 30_000L)
        AttestUtils.requestReprobe()
        assertEquals("due request did not start one attempt", 1, field("reprobeAttempts").getInt(null))
        awaitAttemptEnd()
        return cached
    }

    private fun assertProbeKeyDeleted() {
        assertEquals("probe key not generated once", 1, generated.size)
        assertEquals("probe key not deleted once", 1, deleted.size)
        assertTrue("deleted key is not the probe key", deleted[0] === generated[0])
        assertTrue("probe alias: ${deleted[0].alias}", deleted[0].alias.startsWith("TrickyStoreOSS_probe_"))
    }

    @Test
    fun availableReprobeReplacesTheCachedResult() {
        installKeystore { params ->
            val challenge = params.mapNotNull { it.value?.blob }.single()
            KeyMetadata().apply { certificate = attestationCertificate(challenge) }
        }
        val result = reprobe()
        assertEquals(AttestUtils.ProbeStatus.AVAILABLE, result?.status)
        val data = result!!.attestationData!!
        assertEquals(OS_VERSION, data.osVersion)
        assertEquals(300, data.attestVersion)
        assertArrayEquals(BOOT_KEY, data.verifiedBootKey)
        assertArrayEquals(BOOT_HASH, data.verifiedBootHash)
        assertArrayEquals(MODULE_HASH, data.moduleHash)
        assertProbeKeyDeleted()
    }

    @Test
    fun permanentServiceErrorReplacesTheCachedResult() {
        installKeystore { throw ServiceSpecificException(OUT_OF_KEYS_PERMANENT_ERROR) }
        val result = reprobe()
        assertEquals(AttestUtils.ProbeStatus.FAILED, result?.status)
        assertEquals("permanent_error", result?.failureCategory)
        assertEquals(OUT_OF_KEYS_PERMANENT_ERROR, result?.serviceErrorCode)
        assertNull(result?.attestationData)
        assertProbeKeyDeleted()
    }

    @Test
    fun transientServiceErrorKeepsUnavailableAndRestartsTheBackOff() {
        installKeystore { throw ServiceSpecificException(SYSTEM_ERROR) }
        val result = reprobe()
        assertEquals(AttestUtils.ProbeStatus.UNAVAILABLE, result?.status)
        assertNull("the transient result replaced the cached one", result?.failureCategory)
        assertEquals("failed attempt did not restart the back-off at its end", 31_000L, field("unavailableSinceMs").getLong(null))
        assertTrue(
            "attempt did not report a transient result: ${android.util.Log.lines}",
            android.util.Log.lines.any { it.contains("still unavailable (system_error)") },
        )
        assertProbeKeyDeleted()
    }
}
