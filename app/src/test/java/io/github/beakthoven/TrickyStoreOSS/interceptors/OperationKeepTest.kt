/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.os.ServiceSpecificException
import android.system.keystore2.IKeystoreOperation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/** createOperation as apps use it gives an operation, also while another app holds as many as it can get. */
class OperationKeepTest {
    private companion object {
        /** More than one uid may hold: two such apps would use up ART's 51200 global references. */
        const val TOO_MANY = 51200 / 2
    }

    @get:Rule internal val lab = KeystoreLab()

    /** What an earlier test let go is gone. */
    @Before
    fun setUp() {
        System.gc()
        Thread.sleep(100)
    }

    private fun operation(app: Int, what: String, alias: String = "key"): IKeystoreOperation {
        val answer = lab.createOperation(app, byAlias(alias))
        assertEquals("$what: $answer", null, answer.error)
        return answer.operation()
    }

    /** One after the other, each ended; nothing is collected in between, since the list still holds every one. */
    @Test
    fun eightThousandOperationsOneAfterTheOther() {
        val app = lab.app()
        val key = lab.newKey(app, "key")
        val notCollected = ArrayList<IKeystoreOperation>()
        for (n in 1..8000) {
            val operation = operation(app, "operation $n")
            if (n % 100 == 0) assertTrue("operation $n signs", operation.signsWith(key)) else operation.finish(ByteArray(1), null)
            notCollected += operation
        }
        assertTrue("the next one signs", operation(app, "operation 8001").signsWith(key))
        assertEquals(8000, notCollected.size)
    }

    @Test
    fun anAppAtItsLimitStopsNeitherOtherAppsNorItsOpenOperations() {
        val greedy = lab.app()
        val owner = lab.app()
        val other = lab.app()
        val greedyKey = lab.newKey(greedy, "key")
        val ownerKey = lab.newKey(owner, "key")
        val otherKey = lab.newKey(other, "key")
        val grant = lab.newGrant(owner, byAlias("key"), greedy)
        val begun = operation(greedy, "first")
        begun.update("mess".toByteArray())
        // as many as it gets on the key it was granted, then on its own
        val held = ArrayList<IKeystoreOperation>()
        for (by in listOf(grant, byAlias("key"))) {
            while (held.size < TOO_MANY) {
                val answer = lab.createOperation(greedy, by)
                if (answer.error != null) break
                held += answer.operation()
            }
        }
        val what = "one app holds ${held.size}"
        assertTrue("$what: another app", operation(other, what).signsWith(otherKey))
        assertTrue("$what: the owner of the granted key", operation(owner, what).signsWith(ownerKey))
        val newKey = lab.newKey(other, "new")
        assertTrue("$what: a new key of another app", operation(other, what, "new").signsWith(newKey))
        assertTrue("$what: its first operation goes on", java.security.Signature.getInstance("SHA256withECDSA").run {
            initVerify(greedyKey)
            update("message".toByteArray())
            verify(begun.finish("age".toByteArray(), null))
        })
        assertTrue("$what: one on the granted key goes on", held.first().signsWith(ownerKey))
    }

    @Test
    fun severalThreadsOfOneApp() {
        val app = lab.app()
        val key = lab.newKey(app, "key")
        val signed = together(8) { n -> (1..150).count { operation(app, "thread $n, operation $it").signsWith(key) } }
        assertEquals("signatures", List(8) { 150 }, signed)
    }

    /** KeyMint keeps at least 16 operations open at once; each one is its own. */
    @Test
    fun sixteenOpenOperationsEndInAnyOrder() {
        val app = lab.app()
        val key = lab.newKey(app, "key")
        val open = List(16) { operation(app, "open operation $it") }
        for (n in 0 until 16 step 3) open[n].abort()
        for (n in (0 until 16).reversed()) {
            val signs = runCatching { open[n].signsWith(key) }
            if (n % 3 != 0) assertEquals("operation $n", true, signs.getOrThrow())
            else assertEquals("aborted operation $n", -28, (signs.exceptionOrNull() as? ServiceSpecificException)?.errorCode)
        }
    }

    /** Ended from two threads at the same moment: one of them gets the signature, and the app goes on getting new ones. */
    @Test
    fun anOperationEndedTwiceAtTheSameMoment() {
        val app = lab.app()
        val key = lab.newKey(app, "key")
        repeat(50) { round ->
            val operation = operation(app, "round $round")
            val ends = together(2) { runCatching { operation.signsWith(key) } }
            assertEquals("round $round: signatures", 1, ends.count { it.getOrNull() == true })
        }
    }

    /** A refused request gives the app nothing to hold, so any number of them leaves the app its operations. */
    @Test
    fun refusedRequestsUseNothingUp() {
        val app = lab.app()
        val key = lab.newKey(app, "key")
        lab.newKey(app, "rsa", rsa(512, 65537, purpose = DECRYPT, padding = PKCS1_ENCRYPT))
        val wrongPurpose = operationParams(purpose = DECRYPT)
        val noCipher = operationParams(purpose = DECRYPT, padding = PKCS1_ENCRYPT, nonce = true)
        assertEquals("the cipher without the nonce", null,
            lab.createOperation(app, byAlias("rsa"), operationParams(purpose = DECRYPT, padding = PKCS1_ENCRYPT)).error)
        repeat(TOO_MANY) { n ->
            val error = (if (n % 2 == 0) lab.createOperation(app, byAlias("key"), wrongPurpose) else lab.createOperation(app, byAlias("rsa"), noCipher)).error
            assertTrue("refused request $n: $error", error != null && error != BACKEND_BUSY)
        }
        assertTrue("an operation after them", operation(app, "after refused requests").signsWith(key))
    }

    @Test
    fun aRestartedDaemonGivesOperationsForItsKeys() {
        val app = lab.app()
        val key = lab.newKey(app, "key")
        val before = List(100) { operation(app, "before the restart") }
        lab.restart()
        assertTrue("after the restart", operation(app, "after the restart").signsWith(key))
        assertEquals(100, before.size)
    }
}
