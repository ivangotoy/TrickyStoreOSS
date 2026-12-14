/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.content.pm.IPackageManager
import android.hardware.security.keymint.KeyParameter
import android.hardware.security.keymint.KeyParameterValue
import android.os.IBinder
import android.os.Parcel
import android.system.keystore2.IKeystoreSecurityLevel
import android.system.keystore2.IKeystoreService
import android.system.keystore2.KeyDescriptor
import android.system.keystore2.KeyMetadata
import io.github.beakthoven.TrickyStoreOSS.AttestUtils
import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.util.Date
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Leaf-hack mode, generateKey with a real (keystore2) attest key: keystore2 signs the new leaf with the caller's
 * own attest key, so the leaf must reach the caller unchanged from generateKey and from later getKeyEntry reads
 * (re-signed under the keybox it fails the caller's check against that key). A generateKey without an attest key
 * still gets the leaf hack, also for an alias that held such a leaf before. The same holds for importKey with a
 * real attest key. Parcel, the keystore2 types and the package manager are test stand-ins.
 */
class LeafHackAttestKeyTest {
    companion object {
        private const val UID = 10123
        private const val GRANTEE = 10456
        private const val PKG = "com.example.attest"
        private const val GENERATE_KEY = 2 // IKeystoreSecurityLevel AIDL transaction codes (stand-in)
        private const val IMPORT_KEY = 3
        private const val GET_KEY_ENTRY = 2 // IKeystoreService AIDL transaction codes (stand-in)
        private const val GRANT = 6
        private const val DOMAIN_GRANT = 1 // android.system.keystore2.Domain
        private const val DOMAIN_KEY_ID = 4
        private const val GET_INFO_AND_USE = 4 or 256 // KeyPermission GET_INFO | USE
        private const val NO_AUTH_REQUIRED = 1879048695 // android.hardware.security.keymint.Tag (stub is compile-only)
        private const val ALIAS = "leaf"
    }

    private val target = identityProxy<IBinder>("target")
    private val interceptor = SecurityLevelInterceptor(identityProxy<IKeystoreSecurityLevel>("securityLevel"), 1)
    private val probe = AttestUtils.ProbeResult(AttestUtils.ProbeStatus.AVAILABLE)
    private val saved = mutableMapOf<String, Any?>()

    private fun pkgField(name: String) = PkgConfig::class.java.getDeclaredField(name).apply { isAccessible = true }

    private fun attestField(name: String) = AttestUtils::class.java.getDeclaredField(name).apply { isAccessible = true }

    @Before
    fun setUp() {
        BaseKeystoreInterceptor::class.java.getDeclaredField("keystore").apply { isAccessible = true }
            .set(Keystore2Interceptor, target)
        val pm = object : IPackageManager {
            override fun getPackagesForUid(uid: Int): Array<String>? = if (uid == UID || uid == GRANTEE) arrayOf(PKG) else null

            override fun checkPermission(permName: String, pkgName: String, userId: Int) = -1
        }
        for ((name, value) in listOf("packageModes" to mapOf(PKG to PkgConfig.Mode.LEAF_HACK), "iPm" to pm, "probe" to probe)) {
            saved[name] = pkgField(name).get(null)
            pkgField(name).set(null, value)
        }
        saved["cachedProbeResult"] = attestField("cachedProbeResult").get(null)
        attestField("cachedProbeResult").set(null, probe)
    }

    @After
    fun tearDown() {
        for (name in listOf("packageModes", "iPm", "probe")) pkgField(name).set(null, saved[name])
        attestField("cachedProbeResult").set(null, saved["cachedProbeResult"])
        SecurityLevelInterceptor.keys.clear()
        SecurityLevelInterceptor.patchedResponses.clear()
        SecurityLevelInterceptor.skipLeafHacks.clear()
        SecurityLevelInterceptor.keysByNspace.clear()
        SecurityLevelInterceptor.grants.clear()
    }

    private val leaf: ByteArray by lazy {
        val kp = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
        val name = X500Name("CN=leaf signed by the caller's attest key")
        JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(0), Date(4_000_000_000_000L), name, kp.public)
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(kp.private)).encoded
    }

    private fun descriptor(alias: String) = KeyDescriptor().apply { domain = 0; nspace = -1; this.alias = alias }

    // generateKey(KeyDescriptor key, KeyDescriptor attestationKey, KeyParameter[] params, int flags, byte[] entropy)
    private fun generateKeyRequest(attestKeyAlias: String?) = Parcel.obtain().apply {
        writeInterfaceToken(IKeystoreSecurityLevel.DESCRIPTOR)
        writeTypedObject(descriptor(ALIAS), 0)
        writeTypedObject(attestKeyAlias?.let(::descriptor), 0)
        writeTypedArray(arrayOf(KeyParameter().apply { tag = NO_AUTH_REQUIRED; value = KeyParameterValue.boolValue(true) }), 0)
        writeInt(0)
        writeByteArray(null)
        setDataPosition(0)
    }

    private fun keystore2Reply() = Parcel.obtain().apply {
        writeNoException()
        writeTypedObject(KeyMetadata().apply { certificate = leaf; key = KeyDescriptor().apply { domain = 4; nspace = 77 } }, 0)
        setDataPosition(0)
    }

    /** generateKey through both hooks as the binder interceptor runs them; the post-hook result. */
    private fun generateKey(attestKeyAlias: String?): BinderInterceptor.Result {
        val data = generateKeyRequest(attestKeyAlias)
        assertSame("pre-hook: keystore2 generates the key", BinderInterceptor.Continue, interceptor.onPreTransact(target, GENERATE_KEY, 0, UID, 1, data))
        data.setDataPosition(0)
        return interceptor.onPostTransact(target, GENERATE_KEY, 0, UID, 1, data, keystore2Reply(), 0)
    }

    // importKey(KeyDescriptor key, KeyDescriptor attestationKey, KeyParameter[] params, int flags, byte[] keyData);
    // the hooks read the two descriptors
    private fun importKey(attestKeyAlias: String?): BinderInterceptor.Result {
        val data = Parcel.obtain().apply {
            writeInterfaceToken(IKeystoreSecurityLevel.DESCRIPTOR)
            writeTypedObject(descriptor(ALIAS), 0)
            writeTypedObject(attestKeyAlias?.let(::descriptor), 0)
            setDataPosition(0)
        }
        assertSame("pre-hook: keystore2 imports the key", BinderInterceptor.Continue, interceptor.onPreTransact(target, IMPORT_KEY, 0, UID, 1, data))
        data.setDataPosition(0)
        return interceptor.onPostTransact(target, IMPORT_KEY, 0, UID, 1, data, keystore2Reply(), 0)
    }

    private fun getKeyEntry(by: KeyDescriptor = descriptor(ALIAS), uid: Int = UID): BinderInterceptor.Result {
        val data = Parcel.obtain().apply {
            writeInterfaceToken(IKeystoreService.DESCRIPTOR)
            writeTypedObject(by, 0)
            setDataPosition(0)
        }
        return Keystore2Interceptor.onPreTransact(target, GET_KEY_ENTRY, 0, uid, 1, data)
    }

    // grant(KeyDescriptor key, int granteeUid, int accessVector) through both hooks; keystore2 answers grant id [grantId]
    private fun grant(grantId: Long) {
        val data = Parcel.obtain().apply {
            writeInterfaceToken(IKeystoreService.DESCRIPTOR)
            writeTypedObject(descriptor(ALIAS), 0)
            writeInt(GRANTEE)
            writeInt(GET_INFO_AND_USE)
            setDataPosition(0)
        }
        assertSame("grant pre-hook: grant not tracked", BinderInterceptor.Continue, Keystore2Interceptor.onPreTransact(target, GRANT, 0, UID, 1, data))
        data.setDataPosition(0)
        val reply = Parcel.obtain().apply {
            writeNoException()
            writeTypedObject(KeyDescriptor().apply { domain = DOMAIN_GRANT; nspace = grantId }, 0)
            setDataPosition(0)
        }
        Keystore2Interceptor.onPostTransact(target, GRANT, 0, UID, 1, data, reply, 0)
    }

    @Test
    fun leafSignedByARealAttestKeyReachesTheCallerUnchanged() {
        assertTrue("caller is a leaf-hack target", PkgConfig.needHack(UID))
        assertSame("generateKey: keystore2's chain not passed through", BinderInterceptor.Skip, generateKey("real-attest-key"))
        assertFalse("generateKey: a re-signed chain is cached", SecurityLevelInterceptor.patchedResponses.containsKey(SecurityLevelInterceptor.Key(UID, ALIAS)))
        assertSame("getKeyEntry: keystore2's chain not passed through", BinderInterceptor.Skip, getKeyEntry())

        // a later key under the alias without an attest key gets the leaf hack again
        assertTrue("plain generateKey: leaf not hacked", generateKey(null) is BinderInterceptor.OverrideReply)
        assertTrue("getKeyEntry after a plain generateKey: hacked chain not served", getKeyEntry() is BinderInterceptor.OverrideReply)
    }

    @Test
    fun leafWithoutAnAttestKeyIsHacked() {
        assertTrue("plain generateKey: leaf not hacked", generateKey(null) is BinderInterceptor.OverrideReply)
        assertTrue("re-signed chain not cached", SecurityLevelInterceptor.patchedResponses.containsKey(SecurityLevelInterceptor.Key(UID, ALIAS)))
        assertTrue("getKeyEntry: hacked chain not served", getKeyEntry() is BinderInterceptor.OverrideReply)
    }

    @Test
    fun keyImportedWithARealAttestKeyIsReadUnchanged() {
        assertSame("importKey: post-hook changed keystore2's reply", BinderInterceptor.Skip, importKey("real-attest-key"))
        assertSame("getKeyEntry: keystore2's chain not passed through", BinderInterceptor.Skip, getKeyEntry())
        assertSame(
            "getKeyEntry by key id: keystore2's chain not passed through",
            BinderInterceptor.Skip,
            getKeyEntry(KeyDescriptor().apply { domain = DOMAIN_KEY_ID; nspace = 77 }),
        )

        // an import without an attest key gets the leaf hack on read (getKeyEntry's post-hook)
        assertSame("plain importKey: post-hook changed keystore2's reply", BinderInterceptor.Skip, importKey(null))
        assertSame("getKeyEntry after a plain importKey: leaf hack skipped", BinderInterceptor.Continue, getKeyEntry())
    }

    @Test
    fun leafSignedByARealAttestKeyIsReadUnchangedByKeyIdAndByAGrantee() {
        assertSame("generateKey: keystore2's chain not passed through", BinderInterceptor.Skip, generateKey("real-attest-key"))
        assertSame(
            "getKeyEntry by key id: keystore2's chain not passed through",
            BinderInterceptor.Skip,
            getKeyEntry(KeyDescriptor().apply { domain = DOMAIN_KEY_ID; nspace = 77 }),
        )
        grant(555)
        assertSame(
            "getKeyEntry by the grantee: keystore2's chain not passed through",
            BinderInterceptor.Skip,
            getKeyEntry(KeyDescriptor().apply { domain = DOMAIN_GRANT; nspace = 555 }, GRANTEE),
        )
    }
}
