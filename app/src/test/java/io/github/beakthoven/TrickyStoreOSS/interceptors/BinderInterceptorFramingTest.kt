/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.os.IBinder
import android.os.Parcel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The control messages the native interceptor (binder_interceptor.cpp) sends to BinderInterceptor.onTransact:
 * pre = target, u32 code, u32 flags, i32 uid, i32 pid, u64 request size, request;
 * post = target, code, flags, uid, pid, i32 result, u64 request size, request, u64 reply size, reply.
 * The answer is an action word, and for an override also a result code, a u64 size and the reply. A malformed
 * message reaches no hook and answers Skip, so the native side keeps keystore2's own handling.
 */
class BinderInterceptorFramingTest {
    private companion object {
        const val PRE = 1
        const val POST = 2
        const val SKIP = 1
        const val CONTINUE = 2
        const val OVERRIDE_REPLY = 3
        const val CODE = 7
        const val FLAGS = 0x10
        const val UID = 10123
        const val PID = 4321
        const val RESULT = -32
    }

    private class Recorded(val target: IBinder, val code: Int, val flags: Int, val uid: Int, val pid: Int,
                           val data: List<Int>, val reply: List<Int>?, val result: Int?)

    // the Binder stand-in leaves IBinder abstract; the framing never calls it, so delegate it to a stub
    private class Recorder(private val answer: () -> BinderInterceptor.Result) :
        BinderInterceptor(), IBinder by identityProxy<IBinder>("recorder") {
        val calls = mutableListOf<Recorded>()

        private fun ints(p: Parcel): List<Int> = List(p.dataAvail() / Int.SIZE_BYTES) { p.readInt() }

        override fun onPreTransact(target: IBinder, code: Int, flags: Int, callingUid: Int, callingPid: Int,
                                   data: Parcel): Result {
            calls += Recorded(target, code, flags, callingUid, callingPid, ints(data), null, null)
            return answer()
        }

        override fun onPostTransact(target: IBinder, code: Int, flags: Int, callingUid: Int, callingPid: Int,
                                    data: Parcel, reply: Parcel?, resultCode: Int): Result {
            calls += Recorded(target, code, flags, callingUid, callingPid, ints(data), reply?.let(::ints), resultCode)
            return answer()
        }

        fun deliver(code: Int, message: Parcel): Parcel {
            val reply = Parcel.obtain()
            message.setDataPosition(0)
            assertTrue(onTransact(code, message, reply, 0))
            reply.setDataPosition(0)
            return reply
        }
    }

    private val target = identityProxy<IBinder>("target")

    private fun payload(vararg values: Int) = Parcel.obtain().apply { values.forEach(::writeInt) }

    private fun header(p: Parcel) = p.apply {
        writeStrongBinder(target)
        writeInt(CODE)
        writeInt(FLAGS)
        writeInt(UID)
        writeInt(PID)
    }

    private fun pre(request: Parcel, size: Long = request.dataSize().toLong(), trailing: Boolean = false) =
        header(Parcel.obtain()).apply {
            writeLong(size)
            appendFrom(request, 0, request.dataSize())
            if (trailing) writeInt(0)
        }

    private fun post(request: Parcel, reply: Parcel?, replySize: Long = (reply?.dataSize() ?: 0).toLong()) =
        header(Parcel.obtain()).apply {
            writeInt(RESULT)
            writeLong(request.dataSize().toLong())
            appendFrom(request, 0, request.dataSize())
            writeLong(replySize)
            if (reply != null) appendFrom(reply, 0, reply.dataSize())
        }

    private fun assertHeader(call: Recorded) {
        assertSame(target, call.target)
        assertEquals(CODE, call.code)
        assertEquals(FLAGS, call.flags)
        assertEquals(UID, call.uid)
        assertEquals(PID, call.pid)
    }

    @Test
    fun preTransactHandsTheRequestToTheHookAndWritesItsAction() {
        val hook = Recorder { BinderInterceptor.Continue }
        val reply = hook.deliver(PRE, pre(payload(1, 2, 3)))
        val call = hook.calls.single()
        assertHeader(call)
        assertEquals(listOf(1, 2, 3), call.data)
        assertEquals(CONTINUE, reply.readInt())
        assertEquals(0, reply.dataAvail())
    }

    @Test
    fun malformedPreTransactReachesNoHookAndAnswersSkip() {
        for ((label, message) in listOf(
            "trailing data" to pre(payload(1, 2), trailing = true),
            "size past the end" to pre(payload(1, 2), size = 12),
            "negative size" to pre(payload(1, 2), size = -1),
        )) {
            val hook = Recorder { BinderInterceptor.Continue }
            val reply = hook.deliver(PRE, message)
            assertTrue("$label reached the hook", hook.calls.isEmpty())
            assertEquals("$label answer", SKIP, reply.readInt())
            assertEquals("$label answer length", 0, reply.dataAvail())
        }
    }

    @Test
    fun postTransactHandsRequestReplyAndResultToTheHookAndWritesTheOverride() {
        val replacement = payload(40, 41)
        val hook = Recorder { BinderInterceptor.OverrideReply(5, replacement) }
        val reply = hook.deliver(POST, post(payload(1, 2), payload(9, 8, 7)))
        val call = hook.calls.single()
        assertHeader(call)
        assertEquals(RESULT, call.result)
        assertEquals(listOf(1, 2), call.data)
        assertEquals(listOf(9, 8, 7), call.reply)
        assertEquals(OVERRIDE_REPLY, reply.readInt())
        assertEquals(5, reply.readInt())
        assertEquals(8L, reply.readLong())
        assertEquals(40, reply.readInt())
        assertEquals(41, reply.readInt())
        assertEquals(0, reply.dataAvail())
    }

    @Test
    fun postTransactWithoutReplyPassesNoReply() {
        val hook = Recorder { BinderInterceptor.Skip }
        val reply = hook.deliver(POST, post(payload(1), null))
        val call = hook.calls.single()
        assertEquals(listOf(1), call.data)
        assertNull(call.reply)
        assertEquals(SKIP, reply.readInt())
    }

    @Test
    fun malformedPostTransactReachesNoHookAndAnswersSkip() {
        for ((label, message) in listOf(
            "reply size short of the data" to post(payload(1), payload(9, 8), replySize = 4),
            "reply size past the end" to post(payload(1), payload(9, 8), replySize = 12),
            "missing reply size" to header(Parcel.obtain()).apply {
                writeInt(RESULT)
                writeLong(4)
                writeInt(1)
            },
        )) {
            val hook = Recorder { BinderInterceptor.Continue }
            val reply = hook.deliver(POST, message)
            assertTrue("$label reached the hook", hook.calls.isEmpty())
            assertEquals("$label answer", SKIP, reply.readInt())
            assertEquals("$label answer length", 0, reply.dataAvail())
        }
    }
}
