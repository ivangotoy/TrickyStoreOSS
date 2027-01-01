/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import org.junit.Test

/** What the injection command does today and goes on doing. */
class InjectionCommandTest {
    @Test(timeout = 30_000)
    fun theKeystoreAloneIsFound() = withBothKeystores {
        for (pid in listOf(7, 412, 1017, 32_768, 4_194_303)) assertInjected("pid $pid", pid, run(listOf(keystore(pid))))
    }

    /** Programs whose names begin like the key store's: another service, the command line tool, apps. */
    @Test(timeout = 30_000)
    fun programsWithSimilarNamesAreNotTaken() = withBothKeystores {
        val cli = "/system/bin/keystore_cli_v2"
        val others = listOf(
            Proc(200, 1017, "keystore_cli_v2", listOf(cli, "list"), cli, 21),
            Proc(600, 1017, "keystore_cli_v2", listOf("keystore_cli_v2", "list"), cli, 21),
            Proc(201, 10_234, "my$name", listOf("my$name"), "/system/bin/app_process64", 5),
            Proc(601, 10_234, "${name}x", listOf("com.example.$name"), "/system/bin/app_process64", 5),
        )
        for (one in others) assertInjected(one.argv[0], 412, run(listOf(keystore(), one)))
        assertInjected("all of them", 412, run(listOf(keystore()) + others))
        assertNoneFound("only them", run(others))
    }

    @Test(timeout = 30_000)
    fun withoutAKeystoreTheCommandFailsAndSaysSo() = withBothKeystores { assertNoneFound("no key store", run(emptyList())) }

    /** The file at /system/bin/keystore2 is not the one the key store was started from, its path is the same. */
    @Test(timeout = 30_000)
    fun anOverlayOverSystemBinDoesNotHideTheKeystore() = withBothKeystores {
        assertInjected("overlay", 412, run(listOf(keystore()), fileInode = 9))
        assertInjected("key store started from the overlay", 412, run(listOf(keystore(inode = 9)), fileInode = 9))
    }
}
