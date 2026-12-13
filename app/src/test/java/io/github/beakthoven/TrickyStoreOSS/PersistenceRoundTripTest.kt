/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters
import java.io.File
import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.Certificate
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Software keys survive a daemon restart through PersistenceManager: a saved record loads back with
 * its own uid, alias, key pair, chain and parameters, a second key does not take its place, and a
 * deleted record no longer loads. The key directory is a temporary one.
 */
class PersistenceRoundTripTest {
    // android.hardware.security.keymint.Algorithm (the stub module is compile-only)
    private val EC = 3
    private val RSA = 1

    private lateinit var saved: File
    private lateinit var keys: File

    @Before
    fun setUp() {
        android.util.Log.lines.clear()
        saved = PersistenceManager.dir
        keys = File(Files.createTempDirectory("tsoss-keys").toFile(), "keys")
        PersistenceManager.dir = keys
    }

    @After
    fun tearDown() {
        PersistenceManager.dir = saved
        keys.parentFile!!.deleteRecursively()
    }

    private fun key(algorithm: String): Pair<KeyPair, Certificate> {
        val kp = KeyPairGenerator.getInstance(algorithm).apply { initialize(if (algorithm == "EC") 256 else 2048) }
            .generateKeyPair()
        val name = X500Name("CN=persisted $algorithm")
        val holder = JcaX509v3CertificateBuilder(name, BigInteger.TEN, Date(0), Date(4_000_000_000_000L), name, kp.public)
            .build(JcaContentSignerBuilder(if (algorithm == "EC") "SHA256withECDSA" else "SHA256withRSA").build(kp.private))
        return kp to JcaX509CertificateConverter().getCertificate(holder)
    }

    private fun save(uid: Int, alias: String, kp: KeyPair, cert: Certificate, algorithm: Int, keySize: Int, nspace: Long) =
        PersistenceManager.saveKey(
            uid, alias, 1, false, nspace, 0, kp, null, listOf(cert), byteArrayOf(1, 2, 3),
            KeyGenParameters(keySize = keySize, algorithm = algorithm, purpose = mutableListOf(2, 3), digest = mutableListOf(4)),
        )

    private fun failures() = android.util.Log.lines.filter { it.contains("Failed to") }

    @Test
    fun savedKeysLoadBackAndDeletedKeysDoNot() {
        val (ecPair, ecCert) = key("EC")
        val (rsaPair, rsaCert) = key("RSA")
        assertTrue(save(10123, "ec-key", ecPair, ecCert, EC, 256, 7L))
        assertTrue(save(10456, "rsa-key", rsaPair, rsaCert, RSA, 2048, 9L))
        assertTrue(PersistenceManager.hasRecord(10123, "ec-key"))

        val loaded = PersistenceManager.loadAll().associateBy { it.alias }
        assertEquals(setOf("ec-key", "rsa-key"), loaded.keys)
        val ec = loaded.getValue("ec-key")
        assertEquals(10123, ec.uid)
        assertEquals(7L, ec.nspace)
        assertArrayEquals(ecPair.private.encoded, ec.keyPair!!.private.encoded)
        assertArrayEquals(ecPair.public.encoded, ec.keyPair!!.public.encoded)
        assertArrayEquals(ecCert.encoded, ec.chain.single().encoded)
        assertEquals(EC, ec.params.algorithm)
        assertEquals(listOf(2, 3), ec.params.purpose)
        assertArrayEquals(byteArrayOf(1, 2, 3), ec.metadataBytes)
        val rsa = loaded.getValue("rsa-key")
        assertEquals(10456, rsa.uid)
        assertArrayEquals(rsaPair.private.encoded, rsa.keyPair!!.private.encoded)
        assertArrayEquals(rsaCert.encoded, rsa.chain.single().encoded)
        assertEquals(2048, rsa.params.keySize)

        assertTrue(PersistenceManager.deleteKey(10123, "ec-key"))
        assertFalse(PersistenceManager.hasRecord(10123, "ec-key"))
        assertEquals(listOf("rsa-key"), PersistenceManager.loadAll().map { it.alias })
        assertTrue("no temporary snapshot is left: ${keys.walkTopDown().toList()}", keys.walkTopDown().none { it.name.endsWith(".tmp") })
        assertEquals(emptyList<String>(), failures())
    }
}
