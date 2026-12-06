package io.github.beakthoven.TrickyStoreOSS.interceptors

import io.github.beakthoven.TrickyStoreOSS.interceptors.DeleteForwarding.PreDecision
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * deleteKey of a software key: an alias-addressed delete must also reach keystore2 (a real key may share the
 * alias), keystore2's KEY_NOT_FOUND for it is a successful delete, and the pre-to-post markers stay bounded.
 * ungrant of a software key: the module's grant is dropped and an alias-addressed ungrant also reaches keystore2;
 * its markers are never consumed by a delete reply, another grantee or another key, nor the reverse.
 * A full marker map never turns an alias-addressed call into a success answered without keystore2.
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
        assertForwarded("marker cap reached", DeleteForwarding.preDecision(true, true) { marks++; false })
        assertEquals("marked only when forwarding is otherwise allowed", 2, marks)
    }

    private fun assertForwarded(what: String, decision: PreDecision) =
        assertFalse("$what: $decision answers the call here", decision == PreDecision.SHORT_CIRCUIT || decision == PreDecision.ERROR)

    @Test
    fun aFullMarkerMapStillForwardsAliasCallsUnmarked() {
        // answering success here would leave a real key (delete) or a real grant (ungrant) under the alias
        val pending = DeleteForwarding.PendingDeletes<DeleteForwarding.Marker<String>>(capacity = 1, ttlNanos = Long.MAX_VALUE, clock = { 0L })
        assertTrue(pending.mark(DeleteForwarding.deleteMarker("other")))
        assertForwarded("delete", DeleteForwarding.preDecision(true, true) { pending.mark(DeleteForwarding.deleteMarker("a")) })
        assertForwarded("ungrant", DeleteForwarding.ungrantDecision(true, {}) { pending.mark(DeleteForwarding.ungrantMarker("a", 10010)) })
        assertEquals("no marker recorded beyond the cap", 1, pending.count())
        // the unmarked call's reply is passed through: keystore2's KEY_NOT_FOUND stays an error
        assertFalse(DeleteForwarding.replyAsSuccess({ pending.consume(DeleteForwarding.deleteMarker("a")) }, keyNotFound, keyNotFound))
        assertFalse(DeleteForwarding.replyAsSuccess({ pending.consume(DeleteForwarding.ungrantMarker("a", 10010)) }, keyNotFound, keyNotFound))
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
    fun aliasAddressedUngrantIsForwardedAndTheLocalGrantStillDropped() {
        var removed = 0
        var marks = 0
        assertEquals(PreDecision.FORWARD, DeleteForwarding.ungrantDecision(true, { removed++ }) { marks++; true })
        assertEquals("KEY_ID / GRANT descriptor", PreDecision.SHORT_CIRCUIT,
            DeleteForwarding.ungrantDecision(false, { removed++ }) { marks++; true })
        assertForwarded("marker cap reached", DeleteForwarding.ungrantDecision(true, { removed++ }) { marks++; false })
        assertEquals("module grant dropped on every path", 3, removed)
        assertEquals("marked only when forwarding is otherwise allowed", 2, marks)
    }

    @Test
    fun ungrantAndDeleteMarkersNeverMatchEachOther() {
        val pending = DeleteForwarding.PendingDeletes<DeleteForwarding.Marker<String>>(capacity = 8, ttlNanos = Long.MAX_VALUE, clock = { 0L })
        assertTrue(pending.mark(DeleteForwarding.ungrantMarker("a", 10010)))
        assertFalse("a delete reply consumed an ungrant marker", pending.consume(DeleteForwarding.deleteMarker("a")))
        assertFalse("an ungrant for another grantee consumed the marker", pending.consume(DeleteForwarding.ungrantMarker("a", 10011)))
        assertFalse("an ungrant of another key consumed the marker", pending.consume(DeleteForwarding.ungrantMarker("b", 10010)))
        assertTrue(DeleteForwarding.replyAsSuccess({ pending.consume(DeleteForwarding.ungrantMarker("a", 10010)) }, keyNotFound, keyNotFound))
        assertTrue(pending.mark(DeleteForwarding.deleteMarker("a")))
        assertFalse("an ungrant reply consumed a delete marker", pending.consume(DeleteForwarding.ungrantMarker("a", 10010)))
        assertTrue(pending.consume(DeleteForwarding.deleteMarker("a")))
        assertEquals(0, pending.count())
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
