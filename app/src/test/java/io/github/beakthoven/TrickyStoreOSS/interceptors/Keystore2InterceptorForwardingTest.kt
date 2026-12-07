/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.os.IBinder
import android.os.Parcel
import android.os.ServiceSpecificException
import android.system.keystore2.IKeystoreService
import android.system.keystore2.KeyDescriptor
import android.system.keystore2.KeyEntryResponse
import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test

/**
 * The deleteKey / ungrant hooks of Keystore2Interceptor for a software key, driven through onPreTransact and
 * onPostTransact with the request and reply parcels keystore2 would carry (Parcel, Binder and the keystore2
 * types are test stand-ins). An alias-addressed call drops the software state and goes on to keystore2
 * (Continue), also with the marker map full; keystore2's KEY_NOT_FOUND is turned into success only for a
 * marked call; KEY_ID-addressed calls are answered in the pre-hook.
 */
class Keystore2InterceptorForwardingTest {
    companion object {
        private const val UID = 10123
        private const val GRANTEE = 10456
        private const val DOMAIN_APP = 0
        private const val DOMAIN_KEY_ID = 4
        private const val KEY_NOT_FOUND = 7
        private const val PERMISSION_DENIED = 6
        private const val DELETE_KEY = 5 // IKeystoreService AIDL transaction codes (stand-in)
        private const val UNGRANT = 7
        private const val FILLERS = 256 // Keystore2Interceptor's marker cap
    }

    private val target = identityProxy<IBinder>("target")

    private val keys = SecurityLevelInterceptor.keys
    private val grants = SecurityLevelInterceptor.grants
    private val fillers = (0 until FILLERS).map {
        DeleteForwarding.deleteMarker(SecurityLevelInterceptor.Key(99, "filler$it"))
    }

    @Suppress("UNCHECKED_CAST")
    private val pending = Keystore2Interceptor::class.java.getDeclaredField("pendingDeletes")
        .apply { isAccessible = true }
        .get(null) as DeleteForwarding.PendingDeletes<DeleteForwarding.Marker<SecurityLevelInterceptor.Key>>

    @Before
    fun setUp() {
        // the post-hook compares the target with the registered keystore binder
        BaseKeystoreInterceptor::class.java.getDeclaredField("keystore").apply { isAccessible = true }
            .set(Keystore2Interceptor, target)
    }

    @After
    fun tearDown() {
        fillers.forEach { pending.consume(it) }
        val leftover = pending.count()
        // drained before the check, so a failing test does not leave markers for the next one
        for (key in testKeys) {
            while (pending.consume(DeleteForwarding.deleteMarker(key))) Unit
            while (pending.consume(DeleteForwarding.ungrantMarker(key, GRANTEE))) Unit
        }
        keys.clear()
        grants.clear()
        SecurityLevelInterceptor.keysByNspace.clear()
        assertEquals("a marker was left behind", 0, leftover)
    }

    private val testKeys = mutableListOf<SecurityLevelInterceptor.Key>()

    private fun softwareKey(alias: String): SecurityLevelInterceptor.Key {
        val key = SecurityLevelInterceptor.Key(UID, alias)
        testKeys.add(key)
        keys[key] = SecurityLevelInterceptor.Info(null, null, KeyEntryResponse(), KeyGenParameters())
        return key
    }

    private fun descriptor(domain: Int, nspace: Long, alias: String?) = KeyDescriptor().apply {
        this.domain = domain
        this.nspace = nspace
        this.alias = alias
    }

    private fun request(descriptor: KeyDescriptor, grantee: Int? = null) = Parcel.obtain().apply {
        writeInterfaceToken(IKeystoreService.DESCRIPTOR)
        writeTypedObject(descriptor, 0)
        grantee?.let(::writeInt)
        setDataPosition(0)
    }

    private fun errorReply(code: Int) = Parcel.obtain().apply {
        writeException(ServiceSpecificException(code, "keystore2"))
        setDataPosition(0)
    }

    private fun okReply() = Parcel.obtain().apply {
        writeNoException()
        setDataPosition(0)
    }

    private fun pre(code: Int, data: Parcel) = Keystore2Interceptor.onPreTransact(target, code, 0, UID, 1, data)

    private fun post(code: Int, data: Parcel, reply: Parcel): BinderInterceptor.Result {
        data.setDataPosition(0)
        return Keystore2Interceptor.onPostTransact(target, code, 0, UID, 1, data, reply, 0)
    }

    private fun assertSuccessReply(what: String, result: BinderInterceptor.Result) {
        if (result !is BinderInterceptor.OverrideReply) fail("$what: $result, expected a success reply")
        val reply = (result as BinderInterceptor.OverrideReply).reply
        reply.setDataPosition(0)
        try {
            reply.readException()
        } catch (e: ServiceSpecificException) {
            fail("$what: error reply ${e.errorCode}")
        }
        assertEquals("$what: reply code", 0, result.code)
    }

    @Test
    fun hookCodesAreTheKeystore2Ones() {
        val codes = Keystore2Interceptor.interceptedCodes.toSet()
        assertTrue("deleteKey and ungrant are intercepted: $codes", codes.containsAll(listOf(DELETE_KEY, UNGRANT)))
    }

    @Test
    fun aliasDeleteGoesToKeystore2AndItsKeyNotFoundIsSuccess() {
        val key = softwareKey("del")
        val data = request(descriptor(DOMAIN_APP, -1, "del"))
        assertSame("pre-hook", BinderInterceptor.Continue, pre(DELETE_KEY, data))
        assertFalse("software key still held", keys.containsKey(key))
        assertEquals("marker recorded", 1, pending.count())
        assertSuccessReply("KEY_NOT_FOUND of the forwarded delete", post(DELETE_KEY, data, errorReply(KEY_NOT_FOUND)))
        assertEquals("marker consumed", 0, pending.count())
        // the marker is gone: a later KEY_NOT_FOUND for the alias is keystore2's own answer
        assertSame(BinderInterceptor.Skip, post(DELETE_KEY, data, errorReply(KEY_NOT_FOUND)))
    }

    @Test
    fun aliasDeleteOfARealKeyPassesKeystore2sReplyThrough() {
        softwareKey("shadow")
        val data = request(descriptor(DOMAIN_APP, UID.toLong(), "shadow"))
        assertSame(BinderInterceptor.Continue, pre(DELETE_KEY, data))
        assertSame("keystore2 deleted the real key", BinderInterceptor.Skip, post(DELETE_KEY, data, okReply()))
        assertEquals("marker consumed by a success reply", 0, pending.count())
    }

    @Test
    fun keyIdDeleteIsAnsweredHere() {
        val key = softwareKey("byid")
        SecurityLevelInterceptor.keysByNspace[4711L] = key
        assertSuccessReply("KEY_ID delete", pre(DELETE_KEY, request(descriptor(DOMAIN_KEY_ID, 4711L, null))))
        assertFalse(keys.containsKey(key))
        assertEquals("nothing forwarded, no marker", 0, pending.count())
    }

    @Test
    fun aFullMarkerMapStillForwardsAnAliasDeleteUnmarked() {
        fillers.forEach { assertTrue(pending.mark(it)) }
        val key = softwareKey("full")
        val data = request(descriptor(DOMAIN_APP, -1, "full"))
        assertSame("pre-hook with the marker map full", BinderInterceptor.Continue, pre(DELETE_KEY, data))
        assertFalse("software key still held", keys.containsKey(key))
        assertEquals("no marker beyond the cap", FILLERS, pending.count())
        assertSame("keystore2's KEY_NOT_FOUND passes through", BinderInterceptor.Skip, post(DELETE_KEY, data, errorReply(KEY_NOT_FOUND)))
    }

    @Test
    fun aliasUngrantDropsTheModuleGrantAndGoesToKeystore2() {
        val key = softwareKey("ung")
        grants[1L] = SecurityLevelInterceptor.GrantInfo(UID, GRANTEE, key)
        grants[2L] = SecurityLevelInterceptor.GrantInfo(UID, GRANTEE + 1, key)
        val data = request(descriptor(DOMAIN_APP, -1, "ung"), GRANTEE)
        assertSame("pre-hook", BinderInterceptor.Continue, pre(UNGRANT, data))
        assertEquals("only the grantee's module grant is dropped", setOf(2L), grants.keys)
        assertTrue("the key itself stays", keys.containsKey(key))
        assertSuccessReply("KEY_NOT_FOUND of the forwarded ungrant", post(UNGRANT, data, errorReply(KEY_NOT_FOUND)))
        assertEquals(0, pending.count())
    }

    @Test
    fun forwardedUngrantPassesOtherRepliesThrough() {
        softwareKey("ung2")
        val data = request(descriptor(DOMAIN_APP, -1, "ung2"), GRANTEE)
        assertSame(BinderInterceptor.Continue, pre(UNGRANT, data))
        assertSame(BinderInterceptor.Skip, post(UNGRANT, data, errorReply(PERMISSION_DENIED)))
        assertEquals("marker consumed by an error reply", 0, pending.count())
    }

    @Test
    fun keyIdUngrantIsAnsweredHere() {
        val key = softwareKey("ungid")
        SecurityLevelInterceptor.keysByNspace[4712L] = key
        grants[3L] = SecurityLevelInterceptor.GrantInfo(UID, GRANTEE, key)
        assertSuccessReply("KEY_ID ungrant", pre(UNGRANT, request(descriptor(DOMAIN_KEY_ID, 4712L, null), GRANTEE)))
        assertTrue(grants.isEmpty())
        assertEquals(0, pending.count())
    }

    @Test
    fun aFullMarkerMapStillForwardsAnAliasUngrantUnmarked() {
        fillers.forEach { assertTrue(pending.mark(it)) }
        val key = softwareKey("ungfull")
        grants[4L] = SecurityLevelInterceptor.GrantInfo(UID, GRANTEE, key)
        val data = request(descriptor(DOMAIN_APP, -1, "ungfull"), GRANTEE)
        assertSame("pre-hook with the marker map full", BinderInterceptor.Continue, pre(UNGRANT, data))
        assertTrue("module grant dropped", grants.isEmpty())
        assertSame("keystore2's KEY_NOT_FOUND passes through", BinderInterceptor.Skip, post(UNGRANT, data, errorReply(KEY_NOT_FOUND)))
    }
}
