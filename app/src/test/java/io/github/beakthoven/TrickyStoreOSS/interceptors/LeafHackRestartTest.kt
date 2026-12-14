/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.content.pm.IPackageManager
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.SystemProperties
import android.system.keystore2.IKeystoreService
import android.system.keystore2.KeyDescriptor
import android.system.keystore2.KeyEntryResponse
import android.system.keystore2.KeyMetadata
import io.github.beakthoven.TrickyStoreOSS.AttestUtils
import io.github.beakthoven.TrickyStoreOSS.CertificateGen
import io.github.beakthoven.TrickyStoreOSS.KeyBoxUtils
import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Security
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Leaf-hack mode after a daemon restart: the daemon holds no state about keys made before it started, so whether
 * keystore2's chain gets the leaf hack is decided from the chain getKeyEntry returns. keystore2 returns the leaf
 * alone (no attestation chain) when the app's own attest key signed it: that chain reaches the caller unchanged,
 * read by alias, by key id or by a grantee. A hardware-attested chain (leaf + attestation chain) still gets the
 * leaf hack, and a single certificate without the attestation extension is served as before. Parcel, the keystore2
 * types and the package manager are test stand-ins.
 */
class LeafHackRestartTest {
    companion object {
        private const val UID = 10123
        private const val GRANTEE = 10456
        private const val PKG = "com.example.attest"
        private const val GET_KEY_ENTRY = 2 // IKeystoreService AIDL transaction code (stand-in)
        private const val DOMAIN_APP = 0 // android.system.keystore2.Domain
        private const val DOMAIN_GRANT = 1
        private const val DOMAIN_KEY_ID = 4
        private const val ALGORITHM_EC = 3 // keymint Algorithm.EC
        private const val PURPOSE_SIGN = 2 // keymint KeyPurpose.SIGN
        private const val DIGEST_SHA_2_256 = 4 // keymint Digest.SHA_2_256
        private const val ALIAS = "leaf"
    }

    private val target = identityProxy<IBinder>("target")
    private val probe = AttestUtils.ProbeResult(AttestUtils.ProbeStatus.AVAILABLE)
    private val saved = mutableMapOf<String, Any?>()
    private val certificateFactory = CertificateFactory.getInstance("X.509")

    private fun field(owner: Class<*>, name: String) = owner.getDeclaredField(name).apply { isAccessible = true }

    private fun ecKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME)
            .apply { initialize(ECGenParameterSpec("secp256r1")) }
            .generateKeyPair()

    private fun selfSigned(kp: KeyPair, cn: String): X509Certificate {
        val name = X500Name("CN=$cn")
        return JcaX509CertificateConverter().getCertificate(
            JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(0), Date(4_000_000_000_000L), name, kp.public)
                .build(JcaContentSignerBuilder("SHA256withECDSA").build(kp.private))
        )
    }

    private fun keybox(cn: String): CertificateGen.KeyBox = ecKeyPair().let { CertificateGen.KeyBox(it, listOf(selfSigned(it, cn))) }

    private fun useKeybox(keybox: CertificateGen.KeyBox) =
        field(KeyBoxUtils::class.java, "keyboxSnapshot").set(KeyBoxUtils, mapOf("EC" to keybox))

    // the keybox the leaf hack signs with, and the device's attestation chain keystore2 issues under
    private val moduleKeybox = keybox("Module Keybox Root")
    private val deviceKeybox = keybox("Device Attestation Root")

    /** An attested leaf as keystore2 issues it: leaf with the attestation extension + the device's chain. */
    private val attestedChain: List<ByteArray> by lazy {
        useKeybox(deviceKeybox)
        val params = CertificateGen.KeyGenParameters().apply {
            algorithm = ALGORITHM_EC
            keySize = 256
            purpose = mutableListOf(PURPOSE_SIGN)
            digest = mutableListOf(DIGEST_SHA_2_256)
        }
        val chain = CertificateGen.generateChain(UID, params, ecKeyPair(), 1)
        useKeybox(moduleKeybox)
        assertNotNull("no attested chain: ${android.util.Log.lines.takeLast(5)}", chain)
        assertTrue("attested chain has no attestation chain", chain!!.size > 1)
        chain
    }

    @Before
    fun setUp() {
        // as Main.kt does at daemon start
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        Security.addProvider(BouncyCastleProvider())
        SystemProperties.values["ro.boot.vbmeta.digest"] = "0f".repeat(32)
        Build.VERSION.SECURITY_PATCH = "2025-01-05"
        field(BaseKeystoreInterceptor::class.java, "keystore").set(Keystore2Interceptor, target)
        val pm = object : IPackageManager {
            override fun getPackagesForUid(uid: Int): Array<String>? = if (uid == UID || uid == GRANTEE) arrayOf(PKG) else null

            override fun checkPermission(permName: String, pkgName: String, userId: Int) = -1
        }
        for ((name, value) in listOf("packageModes" to mapOf(PKG to PkgConfig.Mode.LEAF_HACK), "iPm" to pm, "probe" to probe)) {
            saved[name] = field(PkgConfig::class.java, name).get(null)
            field(PkgConfig::class.java, name).set(null, value)
        }
        saved["cachedProbeResult"] = field(AttestUtils::class.java, "cachedProbeResult").get(null)
        field(AttestUtils::class.java, "cachedProbeResult").set(null, probe)
        useKeybox(moduleKeybox)
        restartDaemon()
    }

    @After
    fun tearDown() {
        for (name in listOf("packageModes", "iPm", "probe")) field(PkgConfig::class.java, name).set(null, saved[name])
        field(AttestUtils::class.java, "cachedProbeResult").set(null, saved["cachedProbeResult"])
        field(KeyBoxUtils::class.java, "keyboxSnapshot").set(KeyBoxUtils, emptyMap<String, CertificateGen.KeyBox>())
        SystemProperties.values.clear()
        Build.VERSION.SECURITY_PATCH = null
        restartDaemon()
    }

    /** A fresh daemon: no key, cached response, leaf-hack mark, key id or grant from before. */
    private fun restartDaemon() {
        SecurityLevelInterceptor.keys.clear()
        SecurityLevelInterceptor.patchedResponses.clear()
        SecurityLevelInterceptor.skipLeafHacks.clear()
        SecurityLevelInterceptor.keysByNspace.clear()
        SecurityLevelInterceptor.grants.clear()
    }

    private fun byAlias() = KeyDescriptor().apply { domain = DOMAIN_APP; nspace = -1; alias = ALIAS }

    private fun byKeyId() = KeyDescriptor().apply { domain = DOMAIN_KEY_ID; nspace = 77 }

    private fun byGrant() = KeyDescriptor().apply { domain = DOMAIN_GRANT; nspace = 555 }

    private fun request(by: KeyDescriptor) = Parcel.obtain().apply {
        writeInterfaceToken(IKeystoreService.DESCRIPTOR)
        writeTypedObject(by, 0)
        setDataPosition(0)
    }

    private fun keystore2Reply(leaf: ByteArray, rest: List<ByteArray>) = Parcel.obtain().apply {
        writeNoException()
        val metadata = KeyMetadata().apply {
            certificate = leaf
            certificateChain = if (rest.isEmpty()) null else rest.reduce { a, b -> a + b }
            key = KeyDescriptor().apply { domain = DOMAIN_KEY_ID; nspace = 77 }
        }
        writeTypedObject(KeyEntryResponse().apply { this.metadata = metadata }, 0)
        setDataPosition(0)
    }

    /** getKeyEntry through both hooks as the binder interceptor runs them; the post-hook result. */
    private fun getKeyEntry(by: KeyDescriptor, uid: Int, leaf: ByteArray, rest: List<ByteArray> = emptyList()): BinderInterceptor.Result {
        val data = request(by)
        assertSame("pre-hook: keystore2 answers the read", BinderInterceptor.Continue, Keystore2Interceptor.onPreTransact(target, GET_KEY_ENTRY, 0, uid, 1, data))
        data.setDataPosition(0)
        return Keystore2Interceptor.onPostTransact(target, GET_KEY_ENTRY, 0, uid, 1, data, keystore2Reply(leaf, rest), 0)
    }

    private fun servedMetadata(result: BinderInterceptor.Result): KeyMetadata {
        assertTrue("keystore2's reply not replaced: $result", result is BinderInterceptor.OverrideReply)
        val reply = (result as BinderInterceptor.OverrideReply).reply
        reply.setDataPosition(0)
        reply.readException()
        return reply.readTypedObject(KeyEntryResponse.CREATOR)!!.metadata
    }

    private fun x509(encoded: ByteArray) = certificateFactory.generateCertificate(ByteArrayInputStream(encoded)) as X509Certificate

    /** keystore2's chain for a key made with the app's attest key: the attested leaf alone. */
    private fun attestKeyLeaf(): ByteArray =
        attestedChain[0].also {
            assertNotNull("leaf has no attestation extension", x509(it).getExtensionValue("1.3.6.1.4.1.11129.2.1.17"))
        }

    private fun assertUnchanged(by: KeyDescriptor, uid: Int, label: String) {
        assertSame("$label: keystore2's chain not passed through", BinderInterceptor.Skip, getKeyEntry(by, uid, attestKeyLeaf()))
        assertFalse("$label: a re-signed chain is cached", SecurityLevelInterceptor.patchedResponses.isNotEmpty())
    }

    @Test
    fun leafSignedByAnAttestKeyIsReadUnchangedByAliasAfterARestart() = assertUnchanged(byAlias(), UID, "by alias")

    @Test
    fun leafSignedByAnAttestKeyIsReadUnchangedByKeyIdAfterARestart() = assertUnchanged(byKeyId(), UID, "by key id")

    @Test
    fun leafSignedByAnAttestKeyIsReadUnchangedByAGranteeAfterARestart() = assertUnchanged(byGrant(), GRANTEE, "by grantee")

    @Test
    fun hardwareAttestedChainStillGetsTheLeafHack() {
        val served = servedMetadata(getKeyEntry(byAlias(), UID, attestedChain[0], attestedChain.drop(1)))
        val servedLeaf = x509(served.certificate)
        assertEquals(
            "leaf not re-signed under the keybox",
            (moduleKeybox.certificates[0] as X509Certificate).subjectX500Principal,
            servedLeaf.issuerX500Principal,
        )
        servedLeaf.verify(moduleKeybox.keyPair.public)
        assertArrayEquals("chain not the keybox's", moduleKeybox.certificates[0].encoded, served.certificateChain)
    }

    @Test
    fun singleCertificateWithoutAttestationIsServedAsBefore() {
        val plain = selfSigned(ecKeyPair(), "plain key").encoded
        val served = servedMetadata(getKeyEntry(byAlias(), UID, plain))
        assertArrayEquals("certificate changed", plain, served.certificate)
        assertNull("chain added", served.certificateChain)
    }
}
