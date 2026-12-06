/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import android.os.Build
import android.os.SystemProperties
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Security
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Before
import org.junit.Test

/**
 * AOSP keymaster certificate_utils.cpp sign_cert signs every generated certificate with SHA-256, whatever digests
 * the key authorizes. A forged leaf for a key whose first digest is SHA-512 must still carry SHA256withECDSA.
 * No attestation challenge: generateChain then needs no PackageManager. The attestation probe is seeded (as in
 * BootHashTest) so AndroidUtils never runs it, the boot hash and security patch come from the stand-ins.
 */
class CertificateSignatureDigestTest {
    companion object {
        private const val ALGORITHM_EC = 3 // keymint Algorithm.EC
        private const val PURPOSE_SIGN = 2 // keymint KeyPurpose.SIGN
        private const val DIGEST_SHA_2_512 = 6 // keymint Digest.SHA_2_512
        private const val SECURITY_LEVEL_TEE = 1
        private const val SHA256_WITH_ECDSA = "1.2.840.10045.4.3.2"
    }

    private fun ecKeyPair() =
        KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME)
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()

    private fun field(owner: Class<*>, name: String) = owner.getDeclaredField(name).apply { isAccessible = true }

    @Before
    fun setUp() {
        // as Main.kt does at daemon start
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        Security.addProvider(BouncyCastleProvider())
        // a seeded probe without versions: nothing is cached from it for later test classes
        field(AttestUtils::class.java, "cachedProbeResult")
            .set(null, AttestUtils.ProbeResult(AttestUtils.ProbeStatus.UNAVAILABLE, null))
        SystemProperties.values["ro.boot.vbmeta.digest"] = "0f".repeat(32)
        Build.VERSION.SECURITY_PATCH = "2025-01-05"
        val root = ecKeyPair()
        val name = X500Name("CN=Example Attestation Root")
        val rootCert = JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(0), Date(4_000_000_000_000L), name, root.public)
                .build(JcaContentSignerBuilder("SHA256withECDSA").build(root.private))
        )
        field(KeyBoxUtils::class.java, "keyboxSnapshot")
            .set(KeyBoxUtils, mapOf("EC" to CertificateGen.KeyBox(root, listOf(rootCert))))
    }

    @After
    fun reset() {
        field(KeyBoxUtils::class.java, "keyboxSnapshot").set(KeyBoxUtils, emptyMap<String, CertificateGen.KeyBox>())
        field(AttestUtils::class.java, "cachedProbeResult").set(null, null)
        SystemProperties.values.clear()
        Build.VERSION.SECURITY_PATCH = null
    }

    @Test
    fun leafIsSignedWithSha256WhateverTheKeyDigest() {
        val params = CertificateGen.KeyGenParameters().apply {
            algorithm = ALGORITHM_EC
            keySize = 256
            purpose = mutableListOf(PURPOSE_SIGN)
            digest = mutableListOf(DIGEST_SHA_2_512)
        }
        val chain = CertificateGen.generateChain(10123, params, ecKeyPair(), SECURITY_LEVEL_TEE)
        assertNotNull("no chain: ${android.util.Log.lines.takeLast(5)}", chain)
        val leaf = JcaX509CertificateConverter().getCertificate(org.bouncycastle.cert.X509CertificateHolder(chain!![0]))
            as X509Certificate
        assertEquals("leaf signature algorithm (${leaf.sigAlgName})", SHA256_WITH_ECDSA, leaf.sigAlgOID)
    }
}
