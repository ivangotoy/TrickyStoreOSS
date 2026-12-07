/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.os.IBinder
import android.os.Parcel
import android.os.ServiceSpecificException
import android.system.keystore2.IKeystoreSecurityLevel
import android.system.keystore2.KeyDescriptor
import android.system.keystore2.KeyEntryResponse
import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * importKey and importWrappedKey store a real key under the alias: when the caller (here not a target app)
 * holds a software key under that alias, the call must reach the post-hook, and a successful import drops the
 * software key so later reads get the real one. Other imports are not hooked further. Parcel, Binder and the
 * keystore2 types are test stand-ins.
 */
class SecurityLevelImportTest {
    companion object {
        private const val UID = 10123
        private const val IMPORT_KEY = 3 // IKeystoreSecurityLevel AIDL transaction codes (stand-in)
        private const val IMPORT_WRAPPED_KEY = 4
    }

    private val target = identityProxy<IBinder>("target")

    private val original = identityProxy<IKeystoreSecurityLevel>("securityLevel")

    private val interceptor = SecurityLevelInterceptor(original, 1)

    @After
    fun tearDown() {
        SecurityLevelInterceptor.keys.clear()
    }

    private fun softwareKey(alias: String): SecurityLevelInterceptor.Key {
        val key = SecurityLevelInterceptor.Key(UID, alias)
        SecurityLevelInterceptor.keys[key] = SecurityLevelInterceptor.Info(null, null, KeyEntryResponse(), KeyGenParameters())
        return key
    }

    // importKey(KeyDescriptor, KeyDescriptor attestationKey, KeyParameter[], int flags, byte[] keyData); only the
    // first descriptor is read by the hooks
    private fun request(alias: String) = Parcel.obtain().apply {
        writeInterfaceToken(IKeystoreSecurityLevel.DESCRIPTOR)
        writeTypedObject(KeyDescriptor().apply { domain = 0; nspace = -1; this.alias = alias }, 0)
        writeTypedObject(null as KeyDescriptor?, 0)
        setDataPosition(0)
    }

    private fun reply(error: Int? = null) = Parcel.obtain().apply {
        if (error == null) writeNoException() else writeException(ServiceSpecificException(error, "keystore2"))
        setDataPosition(0)
    }

    private fun pre(code: Int, data: Parcel) = interceptor.onPreTransact(target, code, 0, UID, 1, data)

    private fun post(code: Int, data: Parcel, reply: Parcel): BinderInterceptor.Result {
        data.setDataPosition(0)
        return interceptor.onPostTransact(target, code, 0, UID, 1, data, reply, 0)
    }

    @Test
    fun bothImportsAreIntercepted() {
        val codes = interceptor.interceptedCodes.toSet()
        assertTrue("importKey and importWrappedKey hooked: $codes", codes.containsAll(listOf(IMPORT_KEY, IMPORT_WRAPPED_KEY)))
    }

    @Test
    fun importOverASoftwareKeyDropsIt() {
        for ((code, alias) in listOf(IMPORT_KEY to "imp", IMPORT_WRAPPED_KEY to "wrapped")) {
            val key = softwareKey(alias)
            val data = request(alias)
            assertSame("$alias: pre-hook", BinderInterceptor.Continue, pre(code, data))
            assertTrue("$alias: a failed import keeps the software key", post(code, data, reply(-38)) === BinderInterceptor.Skip && SecurityLevelInterceptor.keys.containsKey(key))
            assertSame("$alias: post-hook", BinderInterceptor.Skip, post(code, data, reply()))
            assertFalse("$alias: software key still served after a real import", SecurityLevelInterceptor.keys.containsKey(key))
        }
    }

    @Test
    fun otherImportsAreNotHooked() {
        softwareKey("other")
        for (code in listOf(IMPORT_KEY, IMPORT_WRAPPED_KEY)) {
            assertSame("alias without software state", BinderInterceptor.Skip, pre(code, request("plain")))
        }
    }
}
