/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import io.github.beakthoven.TrickyStoreOSS.KeyRecords
import io.github.beakthoven.TrickyStoreOSS.KeyRecords.Companion.MIB
import io.github.beakthoven.TrickyStoreOSS.KeyRecords.Companion.freshUid
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AboveLimitSameSizeTest {
    @Test(timeout = 30_000)
    fun aRecordThatDoesNotGrowIsSavedAlsoAboveTheLimit() {
        val records = KeyRecords()
        try {
            val uid = freshUid()
            val owner = ByteArray(32) { 1 }
            repeat(10) { records.plantSized(uid, "old$it", MIB, owner) }
            assertTrue("same size", records.saveSized(uid, "old0", MIB))
            assertTrue("smaller", records.saveSized(uid, "old0", MIB - 1))
            assertFalse("larger", records.saveSized(uid, "old0", MIB))
            assertFalse("new", records.save(uid, "new"))
        } finally {
            records.close()
        }
    }
}
