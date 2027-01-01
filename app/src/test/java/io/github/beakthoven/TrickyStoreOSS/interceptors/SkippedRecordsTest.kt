/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import io.github.beakthoven.TrickyStoreOSS.KeyRecords
import io.github.beakthoven.TrickyStoreOSS.KeyRecords.Companion.MIB
import io.github.beakthoven.TrickyStoreOSS.KeyRecords.Companion.freshUid
import io.github.beakthoven.TrickyStoreOSS.PersistenceManager
import org.junit.Assert.assertEquals
import org.junit.Test

class SkippedRecordsTest {
    @Test(timeout = 30_000)
    fun whatFitsIsLoadedAndTheRestStaysOnTheDisk() {
        val records = KeyRecords()
        try {
            val uid = freshUid()
            val owner = ByteArray(32) { 1 }
            repeat(12) { records.plantSized(uid, "old$it", MIB, owner) }
            assertEquals("records of 1 MiB that were loaded", 8, PersistenceManager.loadAll { owner }.size)
            assertEquals("bytes on the disk", 12L * MIB, records.used(uid))
            val lines = android.util.Log.lines.filter { "$uid" in it.toString() }
            assertEquals("log lines: $lines", 1, lines.size)
        } finally {
            records.close()
        }
    }
}
