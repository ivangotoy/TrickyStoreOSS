/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.os.IBinder
import android.os.ServiceManager
import android.system.keystore2.KeyDescriptor
import io.github.beakthoven.TrickyStoreOSS.PersistenceManager
import java.io.File
import java.nio.file.Files
import java.util.concurrent.ConcurrentHashMap
import kotlin.concurrent.thread
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Before
import org.junit.Test

/**
 * The package manager dies and comes back (a soft reboot), and meanwhile an app was uninstalled and another one got
 * its uid: the new one does not get the keys of the old one. The daemon may end itself with status 0, so that its
 * supervisor starts it again, or go on without these keys; each case runs in a JVM of its own.
 */
class PackageManagerDeathTest {
    private lateinit var dir: File

    @Before
    fun setUp() {
        dir = Files.createTempDirectory("tsoss-owner").toFile()
    }

    @After
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun assertWithheld(vararg steps: String) {
        val result = runInOwnJvm("${javaClass.packageName}.SoftReboot", 256, 25, File(dir, "keys").path, *steps)
        assertEquals("the keys before the death: $result", "true", result.value("before"))
        assertEquals("the package manager did not die: $result", "now", result.value("death"))
        if (result.exit == 0) return // ended by itself after the death, not by the end of the test program
        assertEquals("$result", SoftReboot.SURVIVED, result.exit)
        assertEquals("the new owner of the uid gets, of the old one's: $result", "nothing", result.value("newcomer"))
        assertEquals("the app that was signed anew by another gets, of the old one's: $result", "nothing", result.value("resigned"))
    }

    @Test(timeout = 30_000)
    fun aNewAppDoesNotGetTheKeysOfTheOldOne() = assertWithheld("reinstall")

    /** The first soft reboot changed nothing, the second one did: each new package manager is watched too. */
    @Test(timeout = 30_000)
    fun alsoAfterTheSecondSoftReboot() = assertWithheld("same", "reinstall")
}

/**
 * The daemon with three apps that have a key each. "same": the package manager dies and comes back with the same
 * apps; "reinstall": with another app under the first uid and the second app signed by another; "restart" and
 * "restart-same": no death, a new daemon reads what an earlier one left, with the apps as after these two.
 */
internal object SoftReboot {
    const val SURVIVED = 10
    private const val UID = 10_150
    private const val RESIGNED = 10_160
    private const val SAME = 10_170
    private val before = mapOf(
        UID to App("com.example.old", "old"), RESIGNED to App("com.example.mail", "mail"), SAME to App("com.example.bank", "bank"),
    )
    private val after = before + mapOf(UID to App("com.example.newcomer", "new"), RESIGNED to App("com.example.mail", "another"))

    private val services = ConcurrentHashMap<String, IBinder>()

    private fun say(line: String) {
        println(line)
        System.out.flush()
    }

    @JvmStatic
    fun main(args: Array<String>) {
        PersistenceManager.dir = File(args[0])
        ServiceManager.services = services
        val restarted = args[1].startsWith("restart")
        val bench = SoftwareKeyBench(before + (1 to App("com.example.newcomer", "new"))) // all of them are targets
        bench.open(managerFromService = true)
        var packages = TestPackages(if (args[1] == "restart") after else before)
        services["package"] = packages.binder
        val nspaces = HashMap<Int, Long>()
        if (restarted) {
            bench.level.loadPersistedKeys()
        } else {
            for (uid in before.keys) nspaces[uid] = bench.generate(uid, "login")!!.key.nspace
            say("before=${before.keys.all { bench.signs(it, "login") }}")
            for (step in args.drop(1)) {
                val dead = packages
                packages = TestPackages(if (step == "same") before else after)
                services.remove("package")
                say("death=now")
                // binder tells it in a thread of its own; the new system server needs a while
                val told = thread(isDaemon = true) { dead.die() }
                Thread.sleep(200)
                services["package"] = packages.binder
                told.join(3_000)
                Thread.sleep(1_300) // a daemon that ends itself may take a moment for it
            }
        }
        // what an app of the uid gets of the key "login" it did not make
        fun gets(uid: Int) = listOfNotNull(
            "a signature".takeIf { bench.signs(uid, "login") },
            "a signature by key id".takeIf {
                nspaces[uid]?.let { id -> bench.signs(uid, "", descriptor = KeyDescriptor().apply { domain = 4; nspace = id }) } == true
            },
            "the certificate".takeIf { bench.entry(uid, "login") != null },
            "the alias".takeIf { "login" in bench.listed(uid) },
        ).joinToString(" and ").ifEmpty { "nothing" }
        say("newcomer=${gets(UID)}")
        say("resigned=${gets(RESIGNED)}")
        say("same=${bench.signs(SAME, "login") && bench.entry(SAME, "login") != null && bench.listed(SAME) == listOf("login")}")
        say("unchanged=${bench.signs(UID, "login") && bench.signs(RESIGNED, "login")}")
        Runtime.getRuntime().halt(SURVIVED)
    }
}
