/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import io.github.beakthoven.TrickyStoreOSS.KeyRecords
import io.github.beakthoven.TrickyStoreOSS.KeyRecords.Companion.MIB
import io.github.beakthoven.TrickyStoreOSS.KeyRecords.Companion.freshUid
import io.github.beakthoven.TrickyStoreOSS.PersistenceManager
import io.github.beakthoven.TrickyStoreOSS.RECORD_LIMIT
import java.io.File
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.concurrent.thread
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * Key records up to 8 MiB for one uid: they are saved, come back after a restart, can be replaced and deleted also
 * with no room left, and one uid's records do not count for another. Records of both formats are read.
 */
class RecordsWithinLimitTest {
    private lateinit var records: KeyRecords

    @Before
    fun setUp() {
        records = KeyRecords()
    }

    @After
    fun tearDown() = records.close()

    /** A record of an EC key under the module's sample keybox takes about 5400 bytes. */
    @Test(timeout = 30_000)
    fun fifteenHundredOrdinaryKeysComeBack() {
        val uid = freshUid()
        repeat(1_490) { records.plantSized(uid, "key$it", 5_400, ByteArray(32)) }
        for (i in 1_490 until 1_500) assertTrue("key $i was not saved", records.saveSized(uid, "key$i", 5_400))
        assertEquals(List(1_500) { "key$it" }.toSet(), records.aliases(uid))
    }

    @Test(timeout = 30_000)
    fun justBelowAndOnTheLimitIsSavedAndComesBack() {
        for (free in listOf(1, 0)) {
            val uid = freshUid()
            val fillers = records.fill(uid, free = 10_000)
            assertTrue("a record that leaves $free bytes", records.saveSized(uid, "last", 10_000 - free))
            assertEquals((RECORD_LIMIT - free).toLong(), records.used(uid))
            assertEquals((fillers + "last").toSet(), records.aliases(uid))
        }
        val uid = freshUid()
        assertTrue("one record of 8 MiB", records.saveSized(uid, "big", RECORD_LIMIT))
        assertEquals(setOf("big"), records.aliases(uid))
    }

    @Test(timeout = 30_000)
    fun aReplacementThatIsNotBiggerIsSavedWithNoRoomLeft() {
        val uid = freshUid()
        assertTrue(records.saveSized(uid, "mine", 10_000))
        records.fill(uid)
        repeat(10) { assertTrue("same size, time $it", records.saveSized(uid, "mine", 10_000)) }
        assertTrue("one byte smaller", records.saveSized(uid, "mine", 9_999))
        assertTrue("back into the byte that was left", records.saveSized(uid, "mine", 10_000))
        assertTrue("much smaller", records.saveSized(uid, "mine", 5_000))
        assertTrue("another key in the room that was left", records.saveSized(uid, "other", 5_000))
        assertEquals(RECORD_LIMIT.toLong(), records.used(uid))
        assertTrue(records.aliases(uid).containsAll(listOf("mine", "other")))
    }

    @Test(timeout = 30_000)
    fun deletingMakesRoomAgain() {
        val uid = freshUid()
        val fillers = records.fill(uid)
        assertTrue("a key that is not there", PersistenceManager.deleteKey(uid, "never"))
        repeat(20) {
            assertTrue("delete $it", PersistenceManager.deleteKey(uid, fillers[0]))
            assertTrue("deleted twice", PersistenceManager.deleteKey(uid, fillers[0]))
            assertFalse(PersistenceManager.hasRecord(uid, fillers[0]))
            assertTrue("save $it in the room of the deleted one", records.saveSized(uid, fillers[0], MIB))
        }
        fillers.forEach { assertTrue(PersistenceManager.deleteKey(uid, it)) }
        records.fill(uid)
    }

    /** A daemon that was restarted knows what is on the disk, and the same saves and deletes go on. */
    @Test(timeout = 30_000)
    fun aFullUidGoesOnAfterARestart() {
        val uid = freshUid()
        val size = MIB - 100
        val owner = ByteArray(32) { 1 }
        repeat(8) { records.plantSized(uid, "old$it", size, owner) }
        assertEquals(8, PersistenceManager.loadAll { owner }.size)
        assertTrue("same size", records.saveSized(uid, "old0", size))
        assertTrue("smaller", records.saveSized(uid, "old1", size - 10_000))
        assertTrue("a new one in the room that was left", records.saveSized(uid, "new", 10_000))
        assertTrue(PersistenceManager.deleteKey(uid, "old2"))
        assertTrue("a new one in the room of a deleted one", records.saveSized(uid, "new2", size))
        assertEquals(setOf("old0", "old1", "old3", "old4", "old5", "old6", "old7", "new", "new2"), records.aliases(uid))
    }

    @Test(timeout = 30_000)
    fun aFullUidDoesNotTouchOthers() {
        val uid = freshUid()
        records.fill(uid)
        // the uid of the next app, one that starts with the same digits, the same app of another user
        for (other in listOf(freshUid(), uid * 10, 1_000_000 + uid, uid / 10)) {
            assertTrue("uid $other beside a full $uid", records.save(other, "login"))
            assertTrue("uid $other, again", records.save(other, "login"))
            assertEquals(setOf("login"), records.aliases(other))
            assertTrue(PersistenceManager.deleteKey(other, "login"))
        }
        val second = freshUid()
        records.fill(second)
        assertEquals("a second full uid", RECORD_LIMIT.toLong(), records.used(second))
        assertEquals("the first one", RECORD_LIMIT.toLong(), records.used(uid))
    }

    @Test(timeout = 30_000)
    fun aSaveThatFailsForAnotherReasonTakesNoRoom() {
        val uid = freshUid()
        repeat(20) { assertFalse("an alias of 4097 characters", records.save(uid, "x".repeat(4_097), ByteArray(MIB))) }
        repeat(20) { assertFalse("an empty alias", records.save(uid, "", ByteArray(MIB))) }
        records.fill(uid)
    }

    /** The phone went off while a record was written: what is left of it is no record. */
    @Test(timeout = 30_000)
    fun whatADiedSaveLeftBehindTakesNoRoom() {
        val uid = freshUid()
        assertTrue(records.save(uid, "first"))
        File(records.file(uid, "lost").path + ".tmp").writeBytes(ByteArray(RECORD_LIMIT - 1_000))
        PersistenceManager.loadAll()
        assertTrue("an ordinary key", records.save(uid, "second"))
        assertTrue("the key whose save was lost", records.save(uid, "lost"))
        assertEquals(setOf("first", "second", "lost"), records.aliases(uid))
    }

    /** An operation with a limited key writes its record anew; that also works for an app without any room left. */
    @Test(timeout = 30_000)
    fun aLimitedKeyIsCountedDownWithNoRoomLeft() {
        val uid = freshUid()
        val bench = SoftwareKeyBench(mapOf(uid to App("com.example.full", "signer")))
        bench.open()
        try {
            val public = bench.publicKey(bench.generate(uid, "limited", usageLimit = 3)!!)
            records.fill(uid)
            repeat(2) { assertTrue("use ${it + 1}", bench.signs(uid, "limited", public)) }
            bench.forget()
            bench.level.loadPersistedKeys()
            assertTrue("use 3, after a restart", bench.signs(uid, "limited", public))
            assertFalse("use 4 of 3", bench.signs(uid, "limited", public))
        } finally {
            bench.close()
        }
    }

    @Test(timeout = 30_000)
    fun savesOfTheSameKeyAtTheSameMomentAllSucceedWithNoRoomLeft() {
        val uid = freshUid()
        assertTrue(records.saveSized(uid, "mine", 10_000))
        records.fill(uid)
        val failed = ConcurrentLinkedQueue<String>()
        val threads = List(8) { t ->
            thread(isDaemon = true) { repeat(10) { if (!records.saveSized(uid, "mine", 10_000)) failed.add("thread $t, save $it") } }
        }
        threads.forEach { it.join(20_000) }
        assertTrue("a save did not end", threads.none { it.isAlive })
        assertTrue("refused: $failed", failed.isEmpty())
        assertEquals(RECORD_LIMIT.toLong(), records.used(uid))
        assertTrue("mine" in records.aliases(uid))
    }

    /** Apps make and delete keys while the records are read: those that are not touched all come back, none is half read. */
    @Test(timeout = 30_000)
    fun readingWhileOthersSaveAndDelete() {
        val quiet = freshUid()
        repeat(50) { records.plant(4, quiet, "key$it") }
        val busy = List(4) { freshUid() }
        val failed = ConcurrentLinkedQueue<String>()
        val threads = busy.map { uid ->
            thread(isDaemon = true) {
                repeat(40) {
                    if (!records.save(uid, "k${it % 5}", ByteArray(it * 10))) failed.add("save $uid $it")
                    if (it % 3 == 0 && !PersistenceManager.deleteKey(uid, "k${it % 5}")) failed.add("delete $uid $it")
                }
            }
        }
        do {
            assertEquals(50, PersistenceManager.loadAll().count { it.uid == quiet })
        } while (threads.any { it.isAlive })
        assertTrue("$failed", failed.isEmpty())
    }

    @Test(timeout = 30_000)
    fun recordsOfBothFormatsAreRead() {
        val uid = freshUid()
        val owner = ByteArray(32) { it.toByte() }
        records.plant(3, uid, "three")
        records.plant(3, uid, "three-limited", usageLimit = 5)
        records.plant(4, uid, "four", owner = owner)
        records.plant(2, uid, "two")
        records.plant(5, uid, "five")
        val loaded = PersistenceManager.loadAll().associateBy { it.alias }
        assertEquals(setOf("three", "three-limited", "four"), loaded.keys)
        for (key in loaded.values) {
            assertEquals(KeyRecords.pair.public, key.keyPair!!.public)
            assertEquals(KeyRecords.chain, key.chain)
            assertEquals(listOf(2), key.params.purpose)
        }
        assertNull(loaded["three"]!!.ownerIdentityFingerprint)
        assertEquals("the uses left of an old limited key are not known", 0, loaded["three-limited"]!!.useState!!.lifetimeRemaining)
        // the daemon asks for the owner: a record without one, or with another one, is withheld and kept
        assertEquals(listOf("four"), PersistenceManager.loadAll { owner }.map { it.alias })
        assertEquals(emptyList<String>(), PersistenceManager.loadAll { ByteArray(32) }.map { it.alias })
        assertTrue(PersistenceManager.hasRecord(uid, "three") && PersistenceManager.hasRecord(uid, "four"))
    }

    /** As the test of the limit at the start, with an app that has as much as it may have, and with none. */
    @Test(timeout = 50_000)
    fun aFullAppAndTheOthersGetTheirKeysAtTheStart() {
        for ((how, greedy) in listOf("full" to "9", "none" to "0")) {
            val dir = File(records.dir, how).path
            val result = runInOwnJvm("${javaClass.packageName}.DaemonStart", 96, 20, dir, how)
            assertEquals("$how: $result", "20", result.value("served"))
            assertEquals("$how: $result", greedy, result.value("greedy"))
        }
    }
}
