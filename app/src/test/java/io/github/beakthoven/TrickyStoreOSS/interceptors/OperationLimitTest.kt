/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.system.keystore2.IKeystoreOperation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * An operation the module gave out is a binder object of the daemon: while the app holds it, ended or not, it costs
 * one of ART's 51200 global references (art/runtime/jni/java_vm_ext.cc kGlobalsMax), and the process ends when they
 * run out. So what one uid holds stays below half of that, whatever it does to get more, and the answer is then
 * BACKEND_BUSY, on which the framework waits and asks again (KeyStoreSecurityLevel.createOperation).
 */
class OperationLimitTest {
    private companion object {
        /** Two apps that each held this many would use up every global reference. */
        const val TOO_MANY = 51200 / 2
    }

    @get:Rule internal val lab = KeystoreLab()

    private fun collect() {
        System.gc()
        Thread.sleep(100)
    }

    /** What an earlier test let go is gone. */
    @Before fun setUp() = collect()

    /** Creates and holds operations until the module refuses one; the error, or null when it never did. */
    private fun hold(held: MutableList<IKeystoreOperation>, most: Int = TOO_MANY, create: (Int) -> Answer): Int? {
        while (held.size < most) {
            val answer = create(held.size)
            if (answer.error != null) return answer.error
            held += answer.operation()
        }
        return null
    }

    private fun assertBusy(what: String, error: Int?, held: Int) {
        assertEquals("$what: one app holds $held operations; the answer to one more", BACKEND_BUSY, error)
        assertTrue("$what: $held operations held, two such apps reach 51200", held < TOO_MANY)
    }

    @Test
    fun anAppThatHoldsTooManyIsToldToWaitAndGetsNewOnesLater() {
        val app = lab.app()
        val key = lab.newKey(app, "key")
        val held = ArrayList<IKeystoreOperation>()
        assertBusy("open operations", hold(held) { lab.createOperation(app, byAlias("key")) }, held.size)
        collect()
        assertBusy("open operations after a collection", hold(held) { lab.createOperation(app, byAlias("key")) }, held.size)

        held.clear() // the app lets go of them without ending one, as when its process dies
        val end = System.nanoTime() + 20_000_000_000L
        var error: Int?
        do {
            collect()
            error = hold(held, 8000) { lab.createOperation(app, byAlias("key")) }
        } while (error == BACKEND_BUSY && System.nanoTime() < end)
        assertEquals("all were let go and ${held.size} new ones made; the answer to one more", null, error)
        assertTrue("the last of them signs", held.last().signsWith(key))
    }

    /** An ended operation still is an object the app holds; ending it again and again gives nothing back. */
    @Test
    fun endedOperationsTheAppStillHoldsCount() {
        val app = lab.app()
        lab.newKey(app, "key")
        val held = ArrayList<IKeystoreOperation>()
        val error = hold(held) {
            lab.createOperation(app, byAlias("key")).also { answer ->
                if (answer.error == null) answer.operation().run {
                    abort()
                    abort()
                    runCatching { finish(null, null) }
                    runCatching { update(null) }
                }
            }
        }
        assertBusy("ended operations", error, held.size)
    }

    /** The limit is one for the uid: not one for each key, each name of a key or each security level. */
    @Test
    fun severalKeysAndBothSecurityLevelsShareTheLimit() {
        val app = lab.app()
        val owner = lab.app()
        val levels = listOf(lab.tee, lab.strongBox)
        for (n in 0 until 4) lab.newKey(app, "key $n", at = levels[n % 2])
        lab.newKey(owner, "shared")
        val names = (0 until 4).map { byAlias("key $it") } + lab.newGrant(owner, byAlias("shared"), app)
        val held = ArrayList<IKeystoreOperation>()
        val error = hold(held) { n -> lab.createOperation(app, names[n % names.size], at = levels[n / names.size % 2]) }
        assertBusy("several keys", error, held.size)
    }

    @Test
    fun severalThreadsOfOneAppShareTheLimit() {
        val app = lab.app()
        lab.newKey(app, "key")
        val threads = 8
        val held = List(threads) { ArrayList<IKeystoreOperation>() }
        val errors = together(threads) { n -> hold(held[n], TOO_MANY / threads) { lab.createOperation(app, byAlias("key")) } }
        val all = held.sumOf { it.size }
        assertTrue("several threads: one app holds $all operations, answers to one more: $errors", all < TOO_MANY)
        assertEquals("several threads: the refusals", setOf<Int?>(BACKEND_BUSY), errors.filterNotNull().toSet())
    }
}
