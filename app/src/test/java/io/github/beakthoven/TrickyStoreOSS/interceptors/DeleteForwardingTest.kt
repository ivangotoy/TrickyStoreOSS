package io.github.beakthoven.TrickyStoreOSS.interceptors

import io.github.beakthoven.TrickyStoreOSS.interceptors.DeleteForwarding.PreDecision
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * deleteKey of a software key: an alias-addressed delete must also reach keystore2 (a real key may share the
 * alias), keystore2's KEY_NOT_FOUND for it is a successful delete, and the pre-to-post markers stay bounded.
 */
class DeleteForwardingTest {
    private val keyNotFound = 7 // keystore2 ResponseCode.KEY_NOT_FOUND
    private val permissionDenied = 6 // keystore2 ResponseCode.PERMISSION_DENIED

    @Test
    fun aliasAddressedDeleteIsForwardedOthersAreAnsweredHere() {
        var marks = 0
        assertEquals(PreDecision.FORWARD, DeleteForwarding.preDecision(true, true) { marks++; true })
        assertEquals(PreDecision.SHORT_CIRCUIT, DeleteForwarding.preDecision(true, false) { marks++; true })
        assertEquals(PreDecision.ERROR, DeleteForwarding.preDecision(false, true) { marks++; true })
        assertEquals(PreDecision.SHORT_CIRCUIT, DeleteForwarding.preDecision(true, true) { marks++; false })
        assertEquals("marked only when forwarding is otherwise allowed", 2, marks)
    }

    @Test
    fun onlyKeyNotFoundOfAForwardedDeleteBecomesSuccess() {
        assertTrue(DeleteForwarding.replyAsSuccess({ true }, keyNotFound, keyNotFound))
        assertFalse(DeleteForwarding.replyAsSuccess({ false }, keyNotFound, keyNotFound))
        assertFalse(DeleteForwarding.replyAsSuccess({ true }, permissionDenied, keyNotFound))
        assertFalse(DeleteForwarding.replyAsSuccess({ true }, null, keyNotFound))
    }

    @Test
    fun everyReplyConsumesTheMarker() {
        val pending = DeleteForwarding.PendingDeletes<String>(capacity = 8, ttlNanos = Long.MAX_VALUE, clock = { 0L })
        for (error in listOf(keyNotFound, permissionDenied, null)) {
            assertTrue(pending.mark("a"))
            DeleteForwarding.replyAsSuccess({ pending.consume("a") }, error, keyNotFound)
            assertEquals("marker left after reply $error", 0, pending.count())
        }
    }

    @Test
    fun markersAreCountedConsumedOnceAndBounded() {
        var now = 0L
        val pending = DeleteForwarding.PendingDeletes<String>(capacity = 3, ttlNanos = 100, clock = { now })
        assertTrue(pending.mark("a"))
        assertTrue(pending.mark("a"))
        assertTrue(pending.consume("a"))
        assertTrue("second concurrent delete of one alias keeps its marker", pending.consume("a"))
        assertFalse("each marker is consumed once", pending.consume("a"))
        assertFalse("no marker for another key", pending.consume("b"))

        assertTrue(pending.mark("a"))
        assertTrue(pending.mark("b"))
        assertTrue(pending.mark("c"))
        assertFalse("capacity reached", pending.mark("d"))
        assertEquals(3, pending.count())

        now = 101
        assertTrue("expired markers free their slots", pending.mark("d"))
        assertEquals("a post-hook that never arrives does not keep its marker", 1, pending.count())
        assertFalse(pending.consume("a"))
        assertTrue(pending.consume("d"))
    }
}
