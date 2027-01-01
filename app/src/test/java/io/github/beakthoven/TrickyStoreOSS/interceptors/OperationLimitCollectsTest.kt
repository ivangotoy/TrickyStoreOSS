/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.system.keystore2.IKeystoreOperation
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class OperationLimitCollectsTest {
    @get:Rule internal val lab = KeystoreLab()

    private fun holdUntilRefused(app: Int): Int? {
        val held = ArrayList<IKeystoreOperation>()
        while (held.size < 25600) {
            val answer = lab.createOperation(app, byAlias("key"))
            if (answer.error != null) return answer.error
            held += answer.operation()
        }
        return null
    }

    @Test fun whatTheAppLetGoIsCollectedForTheNextRequest() {
        val app = lab.app()
        lab.newKey(app, "key")
        assertEquals("the app holds as many as it gets", BACKEND_BUSY, holdUntilRefused(app))
        assertEquals("all let go; the answer to the next request", null, lab.createOperation(app, byAlias("key")).error)
    }
}
