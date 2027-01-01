/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import io.github.beakthoven.TrickyStoreOSS.AndroidUtils
import io.github.beakthoven.TrickyStoreOSS.KeyRecords
import io.github.beakthoven.TrickyStoreOSS.KeyRecords.Companion.MIB
import io.github.beakthoven.TrickyStoreOSS.PersistenceManager
import io.github.beakthoven.TrickyStoreOSS.RECORD_LIMIT
import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Key records the daemon does not load at its start: those of an earlier owner of the uid take no room from the owner
 * of now, and an alias that is deleted or gets a new key loses its record also when that was not loaded.
 */
class LeftOutRecordsTest {
    @get:Rule internal val lab = KeystoreLab()
    private val other = ByteArray(32) { 9 }
    private lateinit var records: KeyRecords

    @Before
    fun setUp() {
        records = KeyRecords(PersistenceManager.dir)
    }

    private fun owner(uid: Int) = AndroidUtils.packageSigningIdentityFingerprint(PkgConfig.getPm()!!, uid)!!

    private fun loaded(uid: Int) = SecurityLevelInterceptor.keys.keys.filter { it.uid == uid }.map { it.alias }.toSet()

    @Test
    fun recordsOfAnEarlierOwnerTakeNoRoomAndStay() {
        val app = lab.app()
        val old = List(12) { "old$it" }
        old.forEach { records.plantSized(app, it, MIB, other) }
        records.plantSized(app, "huge", RECORD_LIMIT + 1, other)
        lab.restart()
        assertEquals("keys of the earlier owner that are served", emptySet<String>(), loaded(app))
        val key = lab.newKey(app, "login")
        lab.restart()
        lab.assertWorks("after a restart", app, byAlias("login"), key)
        assertTrue("records of the earlier owner are gone", (old + "huge").all { PersistenceManager.hasRecord(app, it) })
    }

    @Test
    fun aRecordInPlaceOfOneOfAnEarlierOwnerCounts() {
        val app = lab.app()
        records.plantSized(app, "old", MIB, other)
        repeat(7) { records.plantSized(app, "own$it", MIB, owner(app)) }
        lab.restart()
        assertTrue("the eighth MiB", records.saveSized(app, "own7", MIB))
        assertFalse("a ninth MiB in place of the earlier owner's", records.saveSized(app, "old", MIB))
        assertTrue(PersistenceManager.deleteKey(app, "own7"))
        assertTrue("the eighth MiB in place of the earlier owner's", records.saveSized(app, "old", MIB))
        assertFalse("a ninth MiB beside it", records.saveSized(app, "own7", MIB))
    }

    /** The package manager did not answer at the first of the two loads of a start. */
    @Test
    fun recordsWhoseOwnerIsKnownLaterCountAgain() {
        val app = lab.app()
        repeat(9) { records.plantSized(app, "own$it", MIB, owner(app)) }
        PersistenceManager.loadAll { null }
        assertEquals(8, PersistenceManager.loadAll { owner(app) }.size)
        assertFalse("a tenth MiB", records.saveSized(app, "more", MIB))
    }

    @Test
    fun anAliasThatIsDeletedOrGetsANewKeyLosesItsRecord() {
        for (mode in PkgConfig.Mode.entries + null) {
            val app = lab.app(mode)
            val own = List(12) { "own$it" }
            val withheld = List(4) { "old$it" }
            own.forEach { records.plantSized(app, it, MIB, owner(app)) }
            withheld.forEach { records.plantSized(app, it, MIB, other) }
            lab.restart()
            val first = loaded(app)
            assertEquals("$mode: keys loaded", 8, first.size)
            val left = own.filter { it !in first }
            assertEquals("$mode: room for a new key", null, lab.delete(app, byAlias(first.first())).error)
            for ((what, names) in listOf("above the limit" to left, "of an earlier owner" to withheld)) {
                val real = lab.realKey("keystore2's own", 4711)
                val ways = listOf<Pair<String, (String) -> Answer>>(
                    "deleteKey" to { lab.delete(app, byAlias(it)) },
                    "generateKey in keystore2" to { lab.generate(app, it, ec(challenge = false), real = real) },
                    "importKey" to { lab.import(app, it, real) },
                    "generateKey" to { lab.generate(app, it, real = real) },
                )
                ways.zip(names).forEach { (way, name) ->
                    val before = if (PersistenceManager.hasRecord(app, name)) records.file(app, name).length() else 0
                    assertEquals("$mode: $what: setup", MIB.toLong(), before)
                    val answer = way.second(name)
                    assertEquals("$mode: $what: ${way.first}: $answer", null, answer.error)
                    val after = records.file(app, name).length() // 0: gone, small: the new key the module made
                    assertTrue("$mode: $what: the record is still there after ${way.first}", after < MIB / 2)
                }
            }
            first.drop(1).forEach { assertEquals("$mode: delete $it", null, lab.delete(app, byAlias(it)).error) }
            lab.restart()
            val made = if (mode == PkgConfig.Mode.GENERATE) setOf(left[3], withheld[3]) else emptySet()
            assertEquals("$mode: keys after the next start", made, loaded(app))
        }
    }

    @Test
    fun theRealKeyUnderAnAliasWithALeftOutRecordIsStillDeleted() {
        val app = lab.app()
        val grantee = lab.app()
        assertEquals(null, lab.generate(app, "key", ec(challenge = false), real = lab.realKey("keystore2's own", 4711)).error)
        assertEquals(null, lab.grant(app, byAlias("key"), grantee, MAY_DELETE, realId = 77).error)
        records.plantSized(app, "key", 6_000, other)
        val answer = lab.delete(grantee, byId(DOMAIN_GRANT, 77))
        assertFalse("deleteKey of keystore2's key through its grant did not reach keystore2: $answer", answer.fromModule)
        assertEquals("deleteKey of an alias without any key", KEY_NOT_FOUND, lab.delete(app, byAlias("none")).error)
    }
}
