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
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * One app cannot fill the daemon's memory with key records: the records of one uid together stay within 8 MiB, a
 * save above that is refused as any save that fails is, and records of an earlier daemon that lie above it do not
 * keep other apps from getting their keys when the daemon starts.
 */
class RecordLimitTest {
    private lateinit var records: KeyRecords

    @Before
    fun setUp() {
        records = KeyRecords()
    }

    @After
    fun tearDown() = records.close()

    private fun assertRefused(what: String, uid: Int, alias: String, saved: Boolean) {
        assertFalse("$what was saved: the records of the uid take ${records.used(uid)} bytes", saved)
        assertFalse("$what left a record", PersistenceManager.hasRecord(uid, alias))
        val others = File(records.dir, "$uid").listFiles().orEmpty().filter { !it.name.endsWith(".bin") }
        assertTrue("$what left files behind: $others", others.isEmpty())
    }

    @Test(timeout = 30_000)
    fun aSaveAboveTheLimitIsRefused() {
        val uid = freshUid()
        val fillers = records.fill(uid)
        assertRefused("an ordinary record of a full uid", uid, "one-more", records.save(uid, "one-more"))
        assertEquals("the records from before", fillers.toSet(), records.aliases(uid))
    }

    @Test(timeout = 30_000)
    fun oneByteAboveTheLimitIsRefused() {
        val uid = freshUid()
        records.fill(uid, free = 9_999)
        assertRefused("a record one byte too big", uid, "last", records.saveSized(uid, "last", 10_000))
        assertTrue("the refused record took the room of one that fits", records.saveSized(uid, "last", 9_999))
        assertEquals(RECORD_LIMIT.toLong(), records.used(uid))
    }

    @Test(timeout = 30_000)
    fun aSingleRecordAboveTheLimitIsRefused() {
        val uid = freshUid()
        assertRefused("a record of 8 MiB and one byte", uid, "big", records.saveSized(uid, "big", RECORD_LIMIT + 1))
    }

    @Test(timeout = 30_000)
    fun aReplacementAboveTheLimitIsRefusedAndTheOldRecordStays() {
        val uid = freshUid()
        assertTrue(records.saveSized(uid, "mine", 10_000))
        records.fill(uid)
        val before = records.file(uid, "mine").readBytes()
        assertFalse("a full uid's record was replaced by a bigger one", records.saveSized(uid, "mine", 10_001))
        assertArrayEquals("the record after the refused replacement", before, records.file(uid, "mine").readBytes())
    }

    @Test(timeout = 30_000)
    fun deletingMakesRoomAgainAfterARefusal() {
        val uid = freshUid()
        val fillers = records.fill(uid)
        assertRefused("a record of a full uid", uid, "next", records.saveSized(uid, "next", MIB))
        assertTrue(PersistenceManager.deleteKey(uid, fillers[0]))
        assertTrue("no room after a delete", records.saveSized(uid, "next", MIB))
        assertRefused("a record after the room was used again", uid, "next2", records.saveSized(uid, "next2", MIB))
    }

    /** The daemon was restarted in between: what the uid has comes from the disk. */
    @Test(timeout = 30_000)
    fun recordsOfAnEarlierDaemonCount() {
        val uid = freshUid()
        repeat(7) { records.plant(4, uid, "old$it", MIB) }
        PersistenceManager.loadAll()
        assertRefused("a record above the limit with those on the disk", uid, "new", records.saveSized(uid, "new", MIB))
        assertTrue("a record that fits beside those on the disk", records.save(uid, "small"))
    }

    @Test(timeout = 30_000)
    fun savesAtTheSameMomentStayWithinTheLimitTogether() {
        val uid = freshUid()
        val start = CountDownLatch(1)
        val saved = AtomicInteger()
        val threads = List(16) { i ->
            thread(isDaemon = true) {
                start.await()
                if (records.saveSized(uid, "burst$i", MIB)) saved.incrementAndGet()
            }
        }
        start.countDown()
        threads.forEach { it.join(20_000) }
        assertTrue("a save did not end", threads.none { it.isAlive })
        assertTrue("16 saves of 1 MiB at once left ${records.used(uid)} bytes", records.used(uid) <= RECORD_LIMIT)
        assertEquals("records on the disk and saves that were told so", records.used(uid), saved.get().toLong() * MIB)
        // what was refused in the crowd took no room for good
        for (i in saved.get() until 8) assertTrue("record ${i + 1} of 8", records.saveSized(uid, "later$i", MIB))
        assertRefused("a ninth record of 1 MiB", uid, "ninth", records.saveSized(uid, "ninth", MIB))
    }

    /** The app is told so by generateKey and updateSubcomponent, and nothing of the refused key or certificate is served. */
    @Test(timeout = 30_000)
    fun theAppGetsAnErrorAndTheOldStateStays() {
        val uid = freshUid()
        val bench = SoftwareKeyBench(mapOf(uid to App("com.example.full", "signer")))
        bench.open()
        try {
            val public = bench.publicKey(bench.generate(uid, "first")!!)
            val own = bench.updateCertificate(uid, "first", public, 0)
            records.fill(uid, free = 1_000)
            val update = runCatching { bench.updateCertificate(uid, "first", public, 20_000) }.exceptionOrNull()
            assertNotNull("a certificate that takes the uid above the limit was taken", update)
            assertArrayEquals("the certificate after the refused update", own, bench.entry(uid, "first")?.certificate)
            val generate = runCatching { bench.generate(uid, "second") }.exceptionOrNull()
            assertNotNull("a key above the limit was made", generate)
            assertNull("the refused key is served", bench.entry(uid, "second"))
            assertEquals("the keys the app lists", listOf("first"), bench.listed(uid))
            assertTrue("the first key still signs", bench.signs(uid, "first", public))
        } finally {
            bench.close()
        }
    }

    /** About 200 MiB of records of all sizes, the small ones filling what the big ones leave, and a heap of 96 MiB. */
    @Test(timeout = 50_000)
    fun recordsAboveTheLimitDoNotKeepOtherAppsFromTheirKeysAtTheStart() {
        val result = runInOwnJvm("${javaClass.packageName}.DaemonStart", 96, 40, records.dir.path, "flood")
        assertEquals("$result", "20", result.value("served"))
    }
}

/**
 * A daemon that starts with the keys of 20 apps on the disk, made by an earlier daemon half before and half after
 * those of another app ("flood": far above the limit, "full": exactly at it, "none"); prints how many are served.
 */
internal object DaemonStart {
    @JvmStatic
    fun main(args: Array<String>) {
        PersistenceManager.dir = File(args[0])
        val greedy = 10_100
        val others = (10_200 until 10_220).toList()
        val bench = SoftwareKeyBench(others.associateWith { App("com.example.app$it", "signer$it") } + (greedy to App("com.example.greedy", "greedy")))
        bench.open()
        val publics = others.associateWith { uid ->
            if (uid == 10_210) plantFor(greedy, args[1], bench)
            bench.publicKey(bench.generate(uid, "login")!!)
        }
        bench.forget()
        android.util.Log.lines.clear()
        val error = runCatching { bench.level.loadPersistedKeys() }.exceptionOrNull()
        println("start=${error ?: "no error"}")
        println("greedy=${SecurityLevelInterceptor.keys.keys.count { it.uid == greedy }}")
        println("served=${others.count { bench.entry(it, "login") != null && bench.signs(it, "login", publics[it]) }}")
        System.out.flush()
        Runtime.getRuntime().halt(0)
    }

    private fun plantFor(uid: Int, how: String, bench: SoftwareKeyBench) {
        if (how == "none") return
        bench.generate(uid, "own")
        val record = File(PersistenceManager.dir, "$uid").listFiles()!!.single().readBytes()
        val owner = record.copyOfRange(record.size - 32, record.size) // the owner's fingerprint ends the record
        val records = KeyRecords(PersistenceManager.dir)
        if (how == "flood") {
            // in any order the directory is read in, small records are left for the room the big ones leave
            repeat(1_100) {
                if (it % 100 == 0) records.plantSized(uid, "a$it", RECORD_LIMIT - 1, owner)
                records.plantSized(uid, "b$it", 100_000, owner)
                records.plantSized(uid, "c$it", 8_000, owner)
                records.plantSized(uid, "d$it", 8_000, owner)
            }
        } else {
            repeat(7) { records.plantSized(uid, "a$it", MIB, owner) }
            records.plantSized(uid, "rest", MIB - record.size, owner)
            check(records.used(uid) == RECORD_LIMIT.toLong()) { "planted ${records.used(uid)} bytes" }
        }
    }
}
