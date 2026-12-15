/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.config

import java.io.File
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test

/**
 * target.txt is read by PkgConfig.updateTargetPackages: a package named on more than one line keeps the mode of its
 * last line, and each repeat is reported with a warning that names the package and the line that wins.
 */
class TargetConfigTest {
    private lateinit var file: File
    private var savedModes: Any? = null

    private val modesField = PkgConfig::class.java.getDeclaredField("packageModes").apply { isAccessible = true }

    @Before
    fun setUp() {
        android.util.Log.lines.clear()
        savedModes = modesField.get(PkgConfig)
        file = Files.createTempFile("target", ".txt").toFile()
    }

    @After
    fun tearDown() {
        modesField.set(PkgConfig, savedModes)
        file.delete()
    }

    private fun load(text: String) {
        file.writeText(text.trimIndent() + "\n")
        PkgConfig::class.java.getDeclaredMethod("updateTargetPackages", File::class.java).apply { isAccessible = true }
            .invoke(PkgConfig, file)
    }

    @Suppress("UNCHECKED_CAST")
    private fun modes() = modesField.get(PkgConfig) as Map<String, PkgConfig.Mode>

    private fun warnings() = android.util.Log.lines.filter { it.startsWith("5 ") && it.contains("target.txt: ") }

    @Test
    fun repeatedPackageWarnsAndTheLastLineWins() {
        load(
            """
            com.example.app
            com.example.other?
            com.example.app!
            """
        )
        assertEquals("the last line's mode", PkgConfig.Mode.GENERATE, modes()["com.example.app"])
        assertEquals(PkgConfig.Mode.LEAF_HACK, modes()["com.example.other"])
        val warnings = warnings()
        assertEquals("one warning per repeat: $warnings", 1, warnings.size)
        assertEquals(
            "warning text: $warnings",
            true,
            warnings.single().endsWith("target.txt: com.example.app listed more than once; using 'com.example.app!'"),
        )
    }

    @Test
    fun distinctPackagesDoNotWarn() {
        load(
            """
            # comment
            com.example.app
            com.example.other!
            """
        )
        assertEquals(2, modes().size)
        assertEquals("warnings for a file without repeats: ${warnings()}", emptyList<String>(), warnings())
    }
}
