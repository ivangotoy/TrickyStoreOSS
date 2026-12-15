/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.logging

import android.os.SystemProperties
import android.util.Log
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Logger drops lines while logd is not running (init.svc.logd) and logs once it runs: a daemon whose first log
 * call came before logd started must not stay silent for its lifetime. The order of the two calls covers both
 * starting states of a once-only check (already decided "running" by an earlier test, or not decided yet).
 */
class LoggerTest {
    @After
    fun tearDown() {
        SystemProperties.values.remove("init.svc.logd")
    }

    @Test
    fun logsOnceLogdRunsAfterAnEarlierCallWithoutIt() {
        SystemProperties.values["init.svc.logd"] = "stopped"
        Logger.i("logger-test line while logd is stopped")
        assertFalse("logged while logd is stopped: ${Log.lines}", Log.lines.any { it.contains("logger-test line while logd is stopped") })

        SystemProperties.values["init.svc.logd"] = "running"
        Logger.i("logger-test line once logd runs")
        assertTrue("not logged once logd runs: ${Log.lines}", Log.lines.contains("4 logger-test line once logd runs"))
    }
}
