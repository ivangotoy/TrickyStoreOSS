/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.os.IBinder
import android.os.Parcel
import android.os.ServiceSpecificException
import android.system.keystore2.IKeystoreService
import android.system.keystore2.KeyEntryResponse
import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * KeyStore.size() asks keystore2 for getNumberOfEntries(domain, nspace) while KeyStore.aliases() lists through
 * listEntries, which gets the caller's software aliases merged: the count must include them too.
 */
class Keystore2InterceptorCountTest {
    companion object {
        private const val UID = 10123
        private const val OTHER = 10456
        private const val DOMAIN_APP = 0
        private const val DOMAIN_SELINUX = 2
        private const val KEY_NOT_FOUND = 7
        private const val GET_NUMBER_OF_ENTRIES = 8 // IKeystoreService AIDL transaction code (stand-in)
    }

    private val target = identityProxy<IBinder>("target")
    private val keys = SecurityLevelInterceptor.keys

    @Before
    fun setUp() {
        BaseKeystoreInterceptor::class.java.getDeclaredField("keystore").apply { isAccessible = true }
            .set(Keystore2Interceptor, target)
    }

    @After
    fun tearDown() {
        keys.clear()
    }

    private fun softwareKey(uid: Int, alias: String) {
        keys[SecurityLevelInterceptor.Key(uid, alias)] =
            SecurityLevelInterceptor.Info(null, null, KeyEntryResponse(), KeyGenParameters())
    }

    private fun request(domain: Int) = Parcel.obtain().apply {
        writeInterfaceToken(IKeystoreService.DESCRIPTOR)
        writeInt(domain)
        writeLong(-1)
        setDataPosition(0)
    }

    private fun countReply(count: Int) = Parcel.obtain().apply {
        writeNoException()
        writeInt(count)
        setDataPosition(0)
    }

    private fun pre(uid: Int, data: Parcel) =
        Keystore2Interceptor.onPreTransact(target, GET_NUMBER_OF_ENTRIES, 0, uid, 1, data)

    private fun post(uid: Int, data: Parcel, reply: Parcel, resultCode: Int = 0): BinderInterceptor.Result {
        data.setDataPosition(0)
        return Keystore2Interceptor.onPostTransact(target, GET_NUMBER_OF_ENTRIES, 0, uid, 1, data, reply, resultCode)
    }

    private fun countOf(result: BinderInterceptor.Result): Int {
        if (result !is BinderInterceptor.OverrideReply) fail("$result, expected a count reply")
        val reply = (result as BinderInterceptor.OverrideReply).reply
        reply.setDataPosition(0)
        reply.readException()
        return reply.readInt()
    }

    @Test
    fun countIsIntercepted() {
        val codes = Keystore2Interceptor.interceptedCodes.toSet()
        assertTrue("getNumberOfEntries is intercepted: $codes", GET_NUMBER_OF_ENTRIES in codes)
    }

    @Test
    fun softwareKeysOfTheCallerAreAddedToTheCount() {
        softwareKey(UID, "a")
        softwareKey(UID, "b")
        softwareKey(OTHER, "c")
        val data = request(DOMAIN_APP)
        assertSame("pre-hook", BinderInterceptor.Continue, pre(UID, data))
        assertEquals("3 real + 2 software keys of the caller", 5, countOf(post(UID, data, countReply(3))))
    }

    @Test
    fun aCallerWithoutSoftwareKeysIsNotHooked() {
        softwareKey(OTHER, "c")
        assertSame(BinderInterceptor.Skip, pre(UID, request(DOMAIN_APP)))
        assertSame("count passes through", BinderInterceptor.Skip, post(UID, request(DOMAIN_APP), countReply(3)))
    }

    @Test
    fun otherDomainsAndErrorsPassThrough() {
        softwareKey(UID, "a")
        assertSame("SELINUX namespace count", BinderInterceptor.Skip, post(UID, request(DOMAIN_SELINUX), countReply(3)))
        val error = Parcel.obtain().apply {
            writeException(ServiceSpecificException(KEY_NOT_FOUND, "keystore2"))
            setDataPosition(0)
        }
        assertSame("error reply", BinderInterceptor.Skip, post(UID, request(DOMAIN_APP), error))
        assertSame("failed transaction", BinderInterceptor.Skip, post(UID, request(DOMAIN_APP), countReply(3), resultCode = -1))
    }
}
