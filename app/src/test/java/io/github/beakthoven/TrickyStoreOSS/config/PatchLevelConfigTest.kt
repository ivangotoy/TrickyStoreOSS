/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.config

import java.io.File
import java.nio.file.Files
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * security_patch.txt is read by PkgConfig.updatePatchLevel: a line it ignores (no key=value in a multi-line section,
 * an unknown key) or a value no attestation can use is reported once at load with a warning. Keywords, date
 * placeholders and the single-line form are valid and stay silent; what loads is unchanged.
 */
class PatchLevelConfigTest {
    private lateinit var file: File

    @Before
    fun setUp() {
        android.util.Log.lines.clear()
        file = Files.createTempFile("security_patch", ".txt").toFile()
    }

    @After
    fun tearDown() {
        PkgConfig.updatePatchLevel(null)
        file.delete()
    }

    private fun warnings() = android.util.Log.lines.filter { it.contains("security_patch.txt: ") }

    private fun load(text: String) {
        file.writeText(text.trimIndent() + "\n")
        PkgConfig.updatePatchLevel(file)
    }

    @Test
    fun ignoredLinesAndUnusableValuesWarn() {
        load(
            """
            system=2025-01-05
            sytem=2025-02-05
            not a setting
            [com.example.app]
            vendor=2025-13-01
            """
        )
        val warnings = warnings()
        assertTrue("unknown key: $warnings", warnings.any { it.contains("unknown key 'sytem' in global section ignored") })
        assertTrue("line without '=': $warnings", warnings.any { it.contains("line 'not a setting' in global section ignored") })
        assertTrue(
            "invalid date: $warnings",
            warnings.any { it.contains("invalid value '2025-13-01' for vendor in section [com.example.app]") },
        )
        assertEquals("one warning per bad line: $warnings", 3, warnings.size)
        assertEquals("the valid line still loads", "2025-01-05", PkgConfig.globalPatchLevelConfig?.system)
    }

    @Test
    fun keywordsPlaceholdersAndTheSingleLineFormDoNotWarn() {
        load(
            """
            # comment
            system=202411
            vendor=YYYY-MM-05
            boot=device_default
            all=prop
            [com.example.off]
            all=no
            [com.example.single]
            2024-11
            """
        )
        assertEquals("warnings for a valid file: ${warnings()}", emptyList<String>(), warnings())
        assertFalse(android.util.Log.lines.any { it.contains("failed to update patch level") })
    }
}
