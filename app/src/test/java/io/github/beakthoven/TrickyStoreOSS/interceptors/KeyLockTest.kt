/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import io.github.beakthoven.TrickyStoreOSS.KeyRecords
import io.github.beakthoven.TrickyStoreOSS.KeyRecords.Companion.freshUid
import io.github.beakthoven.TrickyStoreOSS.PersistenceManager
import io.github.beakthoven.TrickyStoreOSS.interceptors.SecurityLevelInterceptor.Companion.withKeyLock
import io.github.beakthoven.TrickyStoreOSS.interceptors.SecurityLevelInterceptor.Key
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * What is done with one key is done by one thread at a time, also while the key is made, refused and deleted again
 * and while other threads wait for it; one thread may take the same key again inside; many threads on many keys end.
 */
class KeyLockTest {
    private val uid = freshUid()
    private val bench = SoftwareKeyBench(mapOf(uid to App("com.example.locks", "signer")))
    private lateinit var records: KeyRecords
    private val problems = ConcurrentLinkedQueue<String>()

    @Before
    fun setUp() {
        records = KeyRecords()
        bench.open()
    }

    @After
    fun tearDown() {
        bench.close()
        records.close()
    }

    /** The uid's folder is there already: its first two keys at the same moment are another matter than these tests. */
    private fun withFolder() = assertTrue(records.save(uid, "there"))

    /** Runs [body] in [count] threads that start together; fails when one throws or does not end. */
    private fun together(count: Int, body: (Int) -> Unit) {
        val start = CountDownLatch(1)
        val threads = List(count) { i ->
            thread(isDaemon = true) {
                start.await()
                runCatching { body(i) }.onFailure { problems.add("thread $i: $it") }
            }
        }
        start.countDown()
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(20)
        threads.forEach { it.join(maxOf(1L, (end - System.nanoTime()) / 1_000_000)) }
        val stuck = threads.filter { it.isAlive }.map { t -> t.stackTrace.take(4).joinToString(" < ") }
        assertTrue("threads that did not end: $stuck", stuck.isEmpty())
        assertTrue("$problems", problems.isEmpty())
    }

    /** Runs as the only one on its key, otherwise it is noted. */
    private inner class Alone {
        private val inside = AtomicInteger()
        var runs = 0 // no volatile and no atomic: only the lock keeps this count right

        fun run() {
            if (inside.incrementAndGet() != 1) problems.add("two threads on one key")
            runs++
            if (runs % 8 == 0) Thread.yield()
            inside.decrementAndGet()
        }
    }

    @Test(timeout = 30_000)
    fun oneThreadAtATimeOnOneKey() {
        val alone = Alone()
        together(8) { repeat(5_000) { withKeyLock(Key(uid, "same")) { alone.run() } } }
        assertEquals(40_000, alone.runs)
    }

    /** The same while the key is deleted, made and refused around it, which is when a lock may be given up. */
    @Test(timeout = 30_000)
    fun oneThreadAtATimeWhileTheKeyComesAndGoes() {
        val alone = Alone()
        together(8) { t ->
            repeat(if (t < 6) 3_000 else 60) { i ->
                when (t) {
                    6 -> bench.generate(uid, "same")
                    7 -> { bench.delete(uid, "same"); SecurityLevelInterceptor.cleanupKey(uid, "same") }
                    else -> withKeyLock(Key(uid, "same")) { alone.run() }
                }
                if (t == 5 && i % 50 == 0) runCatching { bench.generate(uid, "same".repeat(2_000)) }
            }
        }
        assertEquals(18_000, alone.runs)
    }

    @Test(timeout = 30_000)
    fun aThreadMayTakeItsKeyAgainAndStillHasItAfterwards() {
        val key = Key(uid, "nested")
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val order = ConcurrentLinkedQueue<String>()
        val holder = thread(isDaemon = true) {
            withKeyLock(key) {
                withKeyLock(key) { withKeyLock(key) { order.add("inner") } }
                runCatching { withKeyLock(key) { error("inside") } }
                entered.countDown()
                release.await()
                order.add("outer ends")
            }
        }
        assertTrue("nested use does not end", entered.await(10, TimeUnit.SECONDS))
        val second = thread(isDaemon = true) { withKeyLock(key) { order.add("second") } }
        second.join(300)
        assertTrue("another thread got the key while it was held", second.isAlive)
        release.countDown()
        listOf(holder, second).forEach { it.join(10_000) }
        assertEquals(listOf("inner", "outer ends", "second"), order.toList())
    }

    @Test(timeout = 30_000)
    fun aFailureInsideGivesTheKeyBack() {
        val key = Key(uid, "fails")
        repeat(3) { assertNotNull(runCatching { withKeyLock(key) { error("inside") } }.exceptionOrNull()) }
        together(4) { assertEquals("value", withKeyLock(key) { "value" }) }
    }

    /** As the hooks use them: the record is written and deleted while the key is held, by many threads on many keys. */
    @Test(timeout = 30_000)
    fun manyThreadsOnManyKeysEnd() {
        withFolder()
        val alone = List(40) { Alone() }
        together(16) { t ->
            repeat(400) { i ->
                val n = (t * 7 + i * 13) % 40
                val key = Key(uid, "key$n")
                withKeyLock(key) {
                    alone[n].run()
                    when (i % 4) {
                        0 -> if (i % 68 == 0 && !records.save(uid, key.alias)) problems.add("save of ${key.alias}")
                        1 -> if (!PersistenceManager.deleteKey(uid, key.alias)) problems.add("delete of ${key.alias}")
                        2 -> withKeyLock(key) { SecurityLevelInterceptor.cleanupKey(uid, key.alias) }
                    }
                }
            }
        }
        assertEquals(16 * 400, alone.sumOf { it.runs })
    }

    /** The calls of an app on a few of its keys from many threads: each call ends, and the keys work afterwards. */
    @Test(timeout = 30_000)
    fun manyCallsAtTheSameMomentEnd() {
        withFolder()
        together(8) { t ->
            repeat(24) { i ->
                val alias = "k${(t + i) % 5}"
                when ((t + i / 3) % 4) {
                    0, 1 -> if (bench.generate(uid, alias) == null) problems.add("generateKey of $alias")
                    2 -> bench.delete(uid, alias)
                    else -> { bench.signs(uid, alias); bench.entry(uid, alias); bench.listed(uid) }
                }
            }
        }
        repeat(5) { assertTrue("k$it", bench.signs(uid, "k$it", bench.publicKey(bench.generate(uid, "k$it")!!))) }
        assertEquals(List(5) { "k$it" }, bench.listed(uid).sorted())
        assertEquals("keys on the disk", List(5) { "k$it" } + "there", records.aliases(uid).sorted())
    }

    @Test(timeout = 30_000)
    fun aLimitedKeyIsNotUsedMoreOftenAtTheSameMoment() {
        val public = bench.publicKey(bench.generate(uid, "limited", usageLimit = 25)!!)
        val signed = AtomicInteger()
        together(8) { repeat(10) { if (bench.signs(uid, "limited", public)) signed.incrementAndGet() } }
        assertEquals("signatures of a key for 25 uses", 25, signed.get())
        bench.forget()
        bench.level.loadPersistedKeys()
        assertFalse("used up, also after a restart", bench.signs(uid, "limited", public))
    }

    /** Saves of one key at the same moment: each is whole, and none trips over the unfinished file of another. */
    @Test(timeout = 30_000)
    fun savesOfOneKeyAtTheSameMoment() {
        together(8) { t -> repeat(10) { if (!records.save(uid, "same", ByteArray(t * 1_000 + it))) problems.add("save $it of thread $t") } }
        val key = PersistenceManager.loadAll().single { it.uid == uid }
        assertEquals("same", key.alias)
        assertEquals("the last save of a thread", 9, key.metadataBytes!!.size % 1_000)
        val files = records.file(uid, "same").parentFile!!.list()!!.toList()
        assertEquals("files of the key: $files", 1, files.size)
    }

    @Test(timeout = 30_000)
    fun anAliasOf4096CharactersIsTakenAndALongerOneIsRefused() {
        for (letter in listOf("a", "\u0436", "\u6f22")) {
            val longest = letter.repeat(4_096)
            val public = bench.publicKey(bench.generate(uid, longest)!!)
            assertTrue(bench.signs(uid, longest, public))
            bench.forget()
            bench.level.loadPersistedKeys()
            assertTrue("after a restart", bench.signs(uid, longest, public))
            bench.delete(uid, longest)
            val tooLong = letter.repeat(4_097)
            assertNotNull("4097 characters", runCatching { bench.generate(uid, tooLong) }.exceptionOrNull())
            assertFalse("the refused key signs", bench.signs(uid, tooLong))
            assertFalse(records.save(uid, tooLong))
            assertEquals(emptyList<String>(), bench.listed(uid))
        }
        assertEquals(emptySet<String>(), records.aliases(uid))
    }
}
