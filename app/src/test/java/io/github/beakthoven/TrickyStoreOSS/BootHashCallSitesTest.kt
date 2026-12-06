/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import android.os.Build
import android.os.SystemProperties
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Security
import java.security.cert.Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import org.bouncycastle.asn1.ASN1Boolean
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Enumerated
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1TaggedObject
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.DERTaggedObject
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.X509CertificateHolder
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotSame
import org.junit.Before
import org.junit.Test

/**
 * The two certificate builders put AndroidUtils.bootHash into the root of trust. With ro.boot.vbmeta.digest
 * already set to something other than a 64-hex digest (the write of setupBootHash is refused) that is the hash
 * setupBootHash chose, here the TEE's; reading the property again gives null and DEROctetString(null) throws, so a
 * generated chain is lost and a leaf hack falls back to the real chain.
 */
class BootHashCallSitesTest {
    companion object {
        private const val ALGORITHM_EC = 3 // keymint Algorithm.EC
        private const val PURPOSE_SIGN = 2 // keymint KeyPurpose.SIGN
        private const val DIGEST_SHA_2_256 = 4 // keymint Digest.SHA_2_256
    }

    private val teeHash = ByteArray(32) { (it + 1).toByte() }

    private fun ecKeyPair() =
        KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME)
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()

    private fun field(owner: Class<*>, name: String) = owner.getDeclaredField(name).apply { isAccessible = true }

    private fun selfSigned(name: String, extension: Extension? = null): Pair<java.security.KeyPair, Certificate> {
        val kp = ecKeyPair()
        val x500 = X500Name(name)
        val builder = JcaX509v3CertificateBuilder(x500, BigInteger.ONE, Date(0), Date(4_000_000_000_000L), x500, kp.public)
        extension?.let(builder::addExtension)
        return kp to JcaX509CertificateConverter().getCertificate(builder.build(JcaContentSignerBuilder("SHA256withECDSA").build(kp.private)))
    }

    /** verifiedBootHash of the root of trust in a certificate's attestation extension. */
    private fun rootOfTrustHash(certificate: Certificate): ByteArray {
        val extension = X509CertificateHolder(certificate.encoded).getExtension(ATTESTATION_OID)
        assertNotNull("no attestation extension", extension)
        val fields = ASN1Sequence.getInstance(extension.extnValue.octets).toArray()
        val rootOfTrust = (fields[6] as ASN1Sequence).toArray().plus((fields[7] as ASN1Sequence).toArray())
            .map { it as ASN1TaggedObject }.single { it.tagNo == 704 }
        return ASN1OctetString.getInstance(ASN1Sequence.getInstance(rootOfTrust.baseObject.toASN1Primitive()).getObjectAt(3)).octets
    }

    @Before
    fun setUp() {
        // as Main.kt does at daemon start
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        Security.addProvider(BouncyCastleProvider())
        // a probe result without versions, as BootHashTest seeds it: AndroidUtils never runs the keystore probe
        field(AttestUtils::class.java, "cachedProbeResult").set(
            null,
            AttestUtils.ProbeResult(AttestUtils.ProbeStatus.AVAILABLE, AttestUtils.AttestationData(null, teeHash, null, null, null, null)),
        )
        SystemProperties.values["ro.boot.vbmeta.digest"] = "ab".repeat(64) // a 128-hex digest, not replaceable
        Build.VERSION.SECURITY_PATCH = "2025-01-05"
        AndroidUtils.setupBootHash()
        val (rootKey, rootCert) = selfSigned("CN=Example Attestation Root")
        field(KeyBoxUtils::class.java, "keyboxSnapshot").set(KeyBoxUtils, mapOf("EC" to CertificateGen.KeyBox(rootKey, listOf(rootCert))))
    }

    @After
    fun reset() {
        field(KeyBoxUtils::class.java, "keyboxSnapshot").set(KeyBoxUtils, emptyMap<String, CertificateGen.KeyBox>())
        field(AttestUtils::class.java, "cachedProbeResult").set(null, null)
        runCatching { field(AndroidUtils::class.java, "chosenBootHash").set(AndroidUtils, null) }
        SystemProperties.values.clear()
        Build.VERSION.SECURITY_PATCH = null
    }

    @Test
    fun generatedChainCarriesTheChosenBootHash() {
        val params = CertificateGen.KeyGenParameters().apply {
            algorithm = ALGORITHM_EC
            keySize = 256
            purpose = mutableListOf(PURPOSE_SIGN)
            digest = mutableListOf(DIGEST_SHA_2_256)
        }
        val chain = CertificateGen.generateChain(10123, params, ecKeyPair(), 1)
        assertNotNull("no generated chain: ${android.util.Log.lines.takeLast(3)}", chain)
        val leaf = CertificateUtils.certificateFactory.generateCertificate(chain!![0].inputStream())
        assertArrayEquals(teeHash, rootOfTrustHash(leaf))
    }

    @Test
    fun hackedLeafWithoutAReadableOriginalHashCarriesTheChosenBootHash() {
        // a real-looking leaf whose root of trust holds no octet string as verifiedBootHash
        val badRootOfTrust = DERSequence(arrayOf<ASN1Encodable>(DEROctetString(ByteArray(32)), ASN1Boolean.TRUE, ASN1Enumerated(0), ASN1Integer(0)))
        val keyDescription = DERSequence(
            arrayOf<ASN1Encodable>(
                ASN1Integer(300), ASN1Enumerated(1), ASN1Integer(300), ASN1Enumerated(1),
                DEROctetString(ByteArray(0)), DEROctetString(ByteArray(0)),
                DERSequence(), DERSequence(arrayOf<ASN1Encodable>(DERTaggedObject(true, 704, badRootOfTrust))),
            )
        )
        val (_, realLeaf) = selfSigned("CN=Android Keystore Key", Extension(ATTESTATION_OID, false, DEROctetString(keyDescription.encoded)))
        val original = arrayOf(realLeaf)
        val hacked = CertificateHack.hackCertificateChain(original, 10123)
        assertNotSame("leaf hack fell back to the real chain: ${android.util.Log.lines.takeLast(3)}", original, hacked)
        assertArrayEquals(teeHash, rootOfTrustHash(hacked[0]))
    }
}
