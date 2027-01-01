/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import java.io.File
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * The other side of PackageManagerDeathTest: an app whose owner is the same has its keys after a soft reboot, from
 * the daemon that went on or from the one that was started after it.
 */
class SameOwnerAfterDeathTest {
    private lateinit var dir: File

    @Before
    fun setUp() {
        dir = Files.createTempDirectory("tsoss-owner").toFile()
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun run(vararg steps: String) =
        runInOwnJvm("${javaClass.packageName}.SoftReboot", 256, 25, File(dir, "keys").path, *steps)

    @Test(timeout = 60_000)
    fun theSameOwnerKeepsItsKeys() {
        val first = run("reinstall")
        assertEquals("$first", "true", first.value("before"))
        assertTrue("ended otherwise than with 0: $first", first.exit == 0 || first.exit == SoftReboot.SURVIVED)
        if (first.exit == SoftReboot.SURVIVED) assertEquals("$first", "true", first.value("same"))
        // the supervisor starts a daemon that ended, and a daemon may also start anew later
        val second = run("restart")
        assertEquals("$second", SoftReboot.SURVIVED, second.exit)
        assertEquals("the same owner after a restart: $second", "true", second.value("same"))
        assertEquals("the new owner after a restart: $second", "nothing", second.value("newcomer"))
        assertEquals("the app signed anew after a restart: $second", "nothing", second.value("resigned"))
    }

    /** The package manager comes back with the same apps: a daemon that goes on has all keys, one that ended gets them. */
    @Test(timeout = 60_000)
    fun nothingIsLostWhenNoOwnerChanged() {
        val first = run("same")
        if (first.exit != 0) {
            assertEquals("$first", SoftReboot.SURVIVED, first.exit)
            for (app in listOf("same", "unchanged")) assertEquals("$app: $first", "true", first.value(app))
        }
        val second = run("restart-same")
        for (app in listOf("same", "unchanged")) assertEquals("$app: $second", "true", second.value(app))
    }
}
