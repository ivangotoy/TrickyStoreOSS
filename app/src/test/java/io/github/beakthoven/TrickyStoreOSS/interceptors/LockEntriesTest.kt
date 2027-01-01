/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import io.github.beakthoven.TrickyStoreOSS.KeyRecords
import java.io.File
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * An app can name any number of aliases: what the daemon keeps in memory does not grow with those it refused and
 * those that were deleted again. Measured in a JVM of its own, where nothing else fills the heap.
 */
class LockEntriesTest {
    private lateinit var dir: File

    @Before
    fun setUp() {
        dir = Files.createTempDirectory("tsoss-locks").toFile()
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun assertNothingKept(what: String) {
        val result = runInOwnJvm("${javaClass.packageName}.AliasGrowth", 256, 40, File(dir, "keys").path, what)
        assertEquals("aliases that were $what: $result", "0", result.value("wrong"))
        val kept = result.value("kept")!!.toLong()
        val named = result.value("named")!!.toLong()
        assertTrue("the aliases that were $what take $named KiB, and $kept KiB more are kept after them", kept < named / 4)
    }

    /** generateKey with aliases of 100000 characters. */
    @Test(timeout = 50_000)
    fun refusedAliasesAreNotKept() = assertNothingKept("refused")

    /** generateKey and then deleteKey, each time with another alias of 4000 characters. */
    @Test(timeout = 50_000)
    fun deletedAliasesAreNotKept() = assertNothingKept("deleted")

    /** generateKey with ordinary aliases by an app that has no room left for its key records. */
    @Test(timeout = 50_000)
    fun aliasesRefusedForLackOfRoomAreNotKept() = assertNothingKept("without-room")
}

/** Names aliases as an app does and prints the heap they still take afterwards, and how many calls went otherwise. */
internal object AliasGrowth {
    private const val UID = 10_100

    private fun used(): Long {
        android.util.Log.lines.clear()
        repeat(3) { System.gc(); Thread.sleep(20) }
        return Runtime.getRuntime().let { it.totalMemory() - it.freeMemory() } / 1024
    }

    @JvmStatic
    fun main(args: Array<String>) {
        val records = KeyRecords(File(args[0]))
        val bench = SoftwareKeyBench(mapOf(UID to App("com.example.naming", "signer")))
        bench.open()
        val (length, count) = if (args[1] == "refused") 100_000 to 200 else 4_000 to if (args[1] == "deleted") 200 else 1_000
        // two bytes a character, on the heap too
        fun alias(i: Int) = "$i-".padEnd(length, '\u0436')
        fun refused(i: Int) = runCatching { bench.generate(UID, alias(i)) }.isFailure && bench.entry(UID, alias(i)) == null
        fun deleted(i: Int): Boolean {
            val made = bench.generate(UID, alias(i)) != null && bench.entry(UID, alias(i)) != null
            bench.delete(UID, alias(i))
            return made && bench.entry(UID, alias(i)) == null
        }
        bench.generate(UID, "warm-up")
        if (args[1] == "without-room") records.fill(UID)
        val call = if (args[1] == "deleted") ::deleted else ::refused
        var wrong = 0
        repeat(20) { if (!call(-it - 1)) wrong++ }
        val before = used()
        repeat(count) {
            if (!call(it)) wrong++
            android.util.Log.lines.clear()
        }
        println("kept=${used() - before}")
        println("named=${2L * length * count / 1024}")
        println("wrong=$wrong")
        System.out.flush()
        Runtime.getRuntime().halt(0)
    }
}
