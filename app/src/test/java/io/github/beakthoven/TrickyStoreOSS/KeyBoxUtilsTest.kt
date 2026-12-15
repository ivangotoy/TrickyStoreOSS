/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import java.io.StringWriter
import java.lang.reflect.InvocationTargetException
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.Security
import java.security.SignatureSpi
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.BeforeClass
import org.junit.Test

/**
 * F38 (6261aed): the keybox algorithm attribute is compared with the normalized key algorithm. A loaded keybox is
 * also checked for a private key that does not match its first certificate and for a certificate not signed by the
 * next one (warnings only).
 */
class KeyBoxUtilsTest {
    companion object {
        private const val WARNING = "Keybox algorithm attribute disagrees with parsed key"

        @BeforeClass
        @JvmStatic
        fun registerBouncyCastle() {
            // as Main.kt does at daemon start
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.addProvider(BouncyCastleProvider())
        }

        /** PEM private key (written at runtime) and a self-signed PEM certificate for a fresh [algorithm] key. */
        fun keyMaterial(algorithm: String, notAfter: Date = Date(4_000_000_000_000L)): Pair<String, String> {
            val kp = KeyPairGenerator.getInstance(algorithm, BouncyCastleProvider.PROVIDER_NAME)
                .apply { initialize(if (algorithm == "EC") 256 else 2048) }
                .generateKeyPair()
            val name = X500Name("CN=test keybox")
            val holder = JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(0), notAfter, name, kp.public)
                .build(JcaContentSignerBuilder(if (algorithm == "EC") "SHA256withECDSA" else "SHA256withRSA").build(kp.private))
            return pem(kp.private) to pem(JcaX509CertificateConverter().getCertificate(holder))
        }

        fun pem(o: Any): String = StringWriter().also { w -> JcaPEMWriter(w).use { it.writeObject(o) } }.toString()
    }

    @Before
    fun clearLog() {
        android.util.Log.lines.clear()
    }

    private fun store(attribute: String?, key: String, cert: String): Pair<*, *> {
        val m = KeyBoxUtils::class.java.getDeclaredMethod("storeKeybox", String::class.java, String::class.java, List::class.java)
        m.isAccessible = true
        return try {
            m.invoke(KeyBoxUtils, attribute, key, listOf(cert)) as Pair<*, *>
        } catch (e: InvocationTargetException) {
            throw e.cause ?: e
        }
    }

    private fun warned() = android.util.Log.lines.any { it.contains(WARNING) }

    @Test
    fun logLinesAreCaptured() {
        // the android.util.Log stand-in from the test sources is the one in use (android.jar's has no such field)
        assertTrue(android.util.Log::class.java.getDeclaredField("lines") != null)
        io.github.beakthoven.TrickyStoreOSS.logging.Logger.w("probe line")
        assertTrue(android.util.Log.lines.any { it.endsWith("probe line") })
    }

    @Test
    fun ecKeyboxWithEcdsaAttributeDoesNotWarn() {
        val (key, cert) = keyMaterial("EC")
        val (algorithm, keybox) = store("ecdsa", key, cert)
        assertEquals("EC", algorithm)
        // the premise of F38: BouncyCastle names the parsed key "ECDSA", not "EC"
        assertEquals("ECDSA", (keybox as CertificateGen.KeyBox).keyPair.private.algorithm)
        assertFalse("EC keybox declared as ecdsa logged a mismatch", warned())
    }

    @Test
    fun rsaKeyboxWithRsaAttributeDoesNotWarn() {
        val (key, cert) = keyMaterial("RSA")
        val (algorithm, _) = store("rsa", key, cert)
        assertEquals("RSA", algorithm)
        assertFalse(warned())
    }

    @Test
    fun realMismatchStillWarns() {
        val (key, cert) = keyMaterial("RSA")
        val (algorithm, _) = store("ecdsa", key, cert)
        assertEquals("RSA", algorithm)
        assertTrue("RSA key declared as ecdsa logged no mismatch", warned())
    }

    /** A keybox.xml laid out like the shipped one (declaration, attributes, indentation, two certificates). */
    private fun keyboxXml(key: String, cert: String, afterChain: String = ""): String {
        fun indent(pem: String, by: String) = pem.trim().lines().joinToString("\n") { by + it }
        return """
            |<?xml version="1.0"?>
            |<AndroidAttestation>
            |    <NumberOfKeyboxes>1</NumberOfKeyboxes>
            |    <Keybox DeviceID="test">
            |        <Key algorithm="ecdsa">
            |            <PrivateKey format="pem">
            |${indent(key, "                ")}
            |            </PrivateKey>
            |            <CertificateChain>
            |                <NumberOfCertificates>2</NumberOfCertificates>
            |                <Certificate format="pem">
            |${indent(cert, "                    ")}
            |                </Certificate>
            |                <Certificate format="pem">
            |${indent(cert, "                    ")}
            |                </Certificate>
            |            </CertificateChain>$afterChain
            |        </Key>
            |    </Keybox>
            |</AndroidAttestation>
            """.trimMargin()
    }

    /**
     * 6a8ec4c's check against a Certificate directly under Key after the CertificateChain sat in the END_TAG branch,
     * which never sees that element (readElementText consumes its end tag), so the stray certificate was appended to
     * the chain. Parsed with the test-only StAX stand-in of XmlPullParserFactory; the valid keybox is the control.
     */
    @Test
    fun certificateAfterTheChainRejectsTheKeybox() {
        val (key, cert) = keyMaterial("EC")
        assertTrue("valid keybox not loaded: ${android.util.Log.lines}", KeyBoxUtils.readFromXml(keyboxXml(key, cert)))
        assertEquals(2, KeyBoxUtils.keyboxes.getValue("EC").certificates.size)
        android.util.Log.lines.clear()
        val stray = "\n            <Certificate format=\"pem\">\n${cert.trim()}\n            </Certificate>"
        assertFalse("keybox with a certificate after the chain loaded", KeyBoxUtils.readFromXml(keyboxXml(key, cert, stray)))
        assertTrue(
            "rejected for another reason: ${android.util.Log.lines}",
            android.util.Log.lines.any {
                it.contains("previous snapshot retained (XmlPullParserException: Unexpected certificate element)")
            },
        )
        KeyBoxUtils.readFromXml(null)
    }

    /** Only the parser's own fixed reasons are logged: a key the PEM parser rejects is named by class, never quoted. */
    @Test
    fun rejectedKeyMaterialIsNotLogged() {
        val (_, cert) = keyMaterial("EC")
        val key = "-----BEGIN EC PRIVATE KEY-----\nTOPSECRETKEYMATERIAL\n-----END EC PRIVATE KEY-----"
        assertFalse("keybox with an unreadable key loaded", KeyBoxUtils.readFromXml(keyboxXml(key, cert)))
        assertTrue("no rejection logged: ${android.util.Log.lines}", android.util.Log.lines.any { it.contains("previous snapshot retained (") })
        assertFalse("key material logged: ${android.util.Log.lines}", android.util.Log.lines.any { it.contains("TOPSECRETKEYMATERIAL") })
        KeyBoxUtils.readFromXml(null)
    }

    /** An expired keybox certificate still loads, with a warning naming the chain position and the expiry date. */
    @Test
    fun expiredCertificateWarnsAndStillLoads() {
        val (key, cert) = keyMaterial("EC", notAfter = Date(1_700_000_000_000L))
        val (algorithm, _) = store("ecdsa", key, cert)
        assertEquals("EC", algorithm)
        assertTrue(
            "no expiry warning: ${android.util.Log.lines}",
            android.util.Log.lines.any { it.contains("Keybox EC certificate 1 of 1 expired on 2023-11-14 22:13:20 UTC") },
        )
    }

    private fun storeChain(attribute: String, key: String, certs: List<String>): Pair<*, *> {
        val m = KeyBoxUtils::class.java.getDeclaredMethod("storeKeybox", String::class.java, String::class.java, List::class.java)
        m.isAccessible = true
        return try {
            m.invoke(KeyBoxUtils, attribute, key, certs) as Pair<*, *>
        } catch (e: InvocationTargetException) {
            throw e.cause ?: e
        }
    }

    private fun consistencyWarnings() =
        android.util.Log.lines.filter { it.contains("does not match certificate") || it.contains("is not signed by certificate") }

    /** A private key that is not the key of the first certificate loads, with a warning naming the keybox. */
    @Test
    fun keyNotMatchingTheLeafWarnsAndStillLoads() {
        for ((attribute, algorithm) in listOf("ecdsa" to "EC", "rsa" to "RSA")) {
            android.util.Log.lines.clear()
            val (key, _) = keyMaterial(algorithm)
            val (_, otherCert) = keyMaterial(algorithm)
            val (loaded, _) = store(attribute, key, otherCert)
            assertEquals(algorithm, loaded)
            assertTrue(
                "$algorithm: no key mismatch warning: ${android.util.Log.lines}",
                android.util.Log.lines.any { it.startsWith("5 ") && it.contains("Keybox $algorithm private key does not match certificate 1") },
            )
        }
    }

    /** A chain whose certificate is not signed by the next one loads, with a warning naming both positions. */
    @Test
    fun brokenChainLinkWarnsAndStillLoads() {
        val (key, cert) = keyMaterial("EC")
        val (_, unrelated) = keyMaterial("EC")
        val (loaded, keybox) = storeChain("ecdsa", key, listOf(cert, unrelated))
        assertEquals("EC", loaded)
        assertEquals(2, (keybox as CertificateGen.KeyBox).certificates.size)
        assertTrue(
            "no chain link warning: ${android.util.Log.lines}",
            android.util.Log.lines.any { it.startsWith("5 ") && it.contains("Keybox EC certificate 1 is not signed by certificate 2") },
        )
        assertFalse("key mismatch reported for a matching key: ${android.util.Log.lines}", android.util.Log.lines.any { it.contains("does not match") })
    }

    /** A consistent keybox (here the one the module ships) raises neither warning and the loaded algorithms are named. */
    @Test
    fun shippedKeyboxIsConsistent() {
        val file = listOf(java.io.File("../module/keybox.xml"), java.io.File("module/keybox.xml")).first { it.exists() }
        assertTrue("shipped keybox not loaded: ${android.util.Log.lines}", KeyBoxUtils.readFromXml(file.readText()))
        assertEquals("consistency warnings for the shipped keybox", emptyList<String>(), consistencyWarnings())
        assertTrue(
            "loaded algorithms not named: ${android.util.Log.lines}",
            android.util.Log.lines.any { it.contains("Successfully updated 2 keyboxes (EC, RSA)") },
        )
        KeyBoxUtils.readFromXml(null)
    }

    /** Serves the signature names the checks use and fails every verification. */
    class FailingSignatureSpi : SignatureSpi() {
        override fun engineInitVerify(publicKey: PublicKey?) {}

        override fun engineInitSign(privateKey: PrivateKey?) {}

        override fun engineUpdate(b: Byte) {}

        override fun engineUpdate(b: ByteArray?, off: Int, len: Int) {}

        override fun engineSign(): ByteArray = ByteArray(8)

        override fun engineVerify(sigBytes: ByteArray?): Boolean = false

        @Deprecated("JCA API") override fun engineSetParameter(param: String?, value: Any?) {}

        @Deprecated("JCA API") override fun engineGetParameter(param: String?): Any? = null
    }

    @Suppress("DEPRECATION") // the (String, String, String) constructor is not in android.jar
    class FirstProvider : Provider("KeyBoxUtilsTestFirst", 1.0, "signatures that never verify") {
        init {
            for (name in listOf("SHA256withECDSA", "SHA256withRSA")) put("Signature.$name", FailingSignatureSpi::class.java.name)
        }
    }

    /**
     * The key and chain checks pin BouncyCastle, as the chain builder does: a provider ahead of it in the default
     * order (the platform providers on a phone) that serves the same signature names must not make a consistent
     * keybox warn. The provider put first here fails every verification. The chain is made here, not read from the
     * shipped keybox: the JDK X.509 factory hands back one cached certificate object per encoding, which also keeps
     * the result of its last verify, so a certificate another test already verified would not reach the provider.
     */
    @Test
    fun consistentKeyboxDoesNotWarnWhenAnotherProviderComesFirst() {
        fun ecKeyPair() = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME).apply { initialize(256) }.generateKeyPair()
        val root = ecKeyPair()
        val leaf = ecKeyPair()
        val rootName = X500Name("CN=test root ${System.nanoTime()}")
        fun certificate(subject: X500Name, subjectKey: java.security.PublicKey) =
            JcaX509CertificateConverter().getCertificate(
                JcaX509v3CertificateBuilder(rootName, BigInteger.valueOf(System.nanoTime()), Date(0), Date(4_000_000_000_000L), subject, subjectKey)
                    .build(JcaContentSignerBuilder("SHA256withECDSA").setProvider(BouncyCastleProvider.PROVIDER_NAME).build(root.private))
            )
        val chain = listOf(pem(certificate(X500Name("CN=test leaf"), leaf.public)), pem(certificate(rootName, root.public)))
        Security.insertProviderAt(FirstProvider(), 1)
        try {
            val (loaded, _) = storeChain("ecdsa", pem(leaf.private), chain)
            assertEquals("EC", loaded)
            assertEquals("consistency warnings with another provider first", emptyList<String>(), consistencyWarnings())
        } finally {
            Security.removeProvider("KeyBoxUtilsTestFirst")
        }
    }

    @Test
    fun validCertificateDoesNotWarnAboutExpiry() {
        val (key, cert) = keyMaterial("RSA")
        store("rsa", key, cert)
        assertFalse("expiry warning for a valid certificate: ${android.util.Log.lines}", android.util.Log.lines.any { it.contains("expired on") })
    }
}
