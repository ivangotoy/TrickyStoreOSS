/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import org.junit.Test

/**
 * The injection command (Android 12 and newer: keystore2, 10 and 11: keystore) takes the key store's own process,
 * user keystore (uid 1017) from /system/bin, whatever name an app gives to processes of its own.
 */
class InjectionTargetTest {
    /** What an app can start: its name is free, its uid is the app's. */
    private fun InjectionBench.impostors(pid: Int): Map<String, Proc> {
        val own = "/data/app/com.example.app/lib/arm64/$name"
        return mapOf(
            "an app's process with the name" to Proc(pid, 10_234, name, listOf(name), "/system/bin/app_process64", 5),
            "an app's own program with the name" to Proc(pid, 10_234, name, listOf(own), own, 77),
            "an app's program that shows the key store's command line" to
                Proc(pid, 10_234, name, listOf("/system/bin/$name", "/data/misc/keystore"), own, 77),
            "the key store's program started by an app" to
                Proc(pid, 10_234, name, listOf("/system/bin/$name", "/data/misc/keystore"), "/system/bin/$name"),
            "a uid that has 1017 in it" to Proc(pid, 11_017, name, listOf("/system/bin/$name"), "/system/bin/app_process64", 5),
            "the same app of another user" to Proc(pid, 1_011_017, name, listOf("/system/bin/$name"), "/system/bin/app_process64", 5),
            "an isolated process" to Proc(pid, 99_017, name, listOf("keystore", "1017", name), "/system/bin/app_process64", 5),
            "only the thread's name" to Proc(pid, 10_234, name, listOf("com.example.app"), "/system/bin/app_process64", 5),
            "only the command line" to Proc(pid, 10_234, "com.example.app", listOf("/system/bin/$name"), "/system/bin/app_process64", 5),
        )
    }

    @Test(timeout = 60_000)
    fun anImpostorIsNotTaken() = withBothKeystores {
        for (pid in listOf(300, 20_017)) {
            for ((what, impostor) in impostors(pid)) assertInjected("$what, pid $pid", 412, run(listOf(keystore(), impostor)))
        }
    }

    /** Process numbers and names that look like the key store's uid in a list of processes. */
    @Test(timeout = 30_000)
    fun aNumberInAListIsNotTakenForTheUid() = withBothKeystores {
        val app = "/system/bin/app_process64"
        val many = listOf(
            Proc(1017, 10_234, name, listOf("/system/bin/$name"), app, 5),
            Proc(10_170, 10_235, "1017 $name", listOf("1017 /system/bin/$name"), app, 5),
            Proc(10_171, 10_236, name, listOf("$name\n 1017 10171 /system/bin/$name", "1017"), app, 5),
            Proc(21_017, 11_017, name, listOf("keystore 1017 412 /system/bin/$name"), app, 5),
        )
        for (one in many) assertInjected("pid ${one.pid}", 412, run(listOf(keystore(), one)))
        assertInjected("all at once", 412, run(listOf(keystore()) + many))
        assertInjected("all at once, key store last", 30_412, run(listOf(keystore(30_412)) + many))
    }

    /** keystore2 is not running at this moment: the command fails instead of going into an app. */
    @Test(timeout = 30_000)
    fun withoutAKeystoreNoImpostorIsTaken() = withBothKeystores {
        for ((what, impostor) in impostors(300)) assertNoneFound(what, run(listOf(impostor)))
        assertNoneFound("all of them", run(impostors(0).values.mapIndexed { i, p -> p.copy(pid = 300 + i) }))
    }

    @Test(timeout = 30_000)
    fun anImpostorThatEndsMeanwhileIsNoMatter() = withBothKeystores {
        for (pid in listOf(300, 20_017)) {
            val gone = Proc(pid, 10_234, name, listOf(name), "/system/bin/app_process64", 5, gone = true)
            assertInjected("gone, pid $pid", 412, run(listOf(keystore(), gone)))
        }
    }

    /** A root manager laid another file over /system/bin/keystore2 after the key store had started. */
    @Test(timeout = 30_000)
    fun anImpostorUnderAnOverlayIsNotTaken() = withBothKeystores {
        for ((what, impostor) in impostors(300)) {
            val overlaid = if (impostor.exe == "/system/bin/$name") impostor.copy(inode = 9) else impostor
            assertInjected("$what, overlay", 412, run(listOf(keystore(), overlaid), fileInode = 9))
        }
    }
}
