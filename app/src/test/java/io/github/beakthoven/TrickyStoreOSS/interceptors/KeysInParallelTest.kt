/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import org.junit.Assert.assertTrue
import org.junit.Test

class KeysInParallelTest {
    @Test(timeout = 30_000)
    fun oneHeldKeyDoesNotHoldTheOthers() {
        val held = CountDownLatch(1)
        val release = CountDownLatch(1)
        val done = AtomicInteger()
        fun lock(uid: Int, alias: String, action: () -> Unit) =
            thread(isDaemon = true) { SecurityLevelInterceptor.withKeyLock(SecurityLevelInterceptor.Key(uid, alias), action) }
        lock(10_001, "held") { held.countDown(); release.await() }
        assertTrue(held.await(5, TimeUnit.SECONDS))
        val others = List(64) { lock(10_100 + it, "login$it") { done.incrementAndGet() } }
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (done.get() < 48 && System.nanoTime() < end) Thread.sleep(10)
        val ran = done.get()
        release.countDown()
        others.forEach { it.join(5_000) }
        assertTrue("only $ran of 64 keys of other apps could be used while one key was held", ran >= 48)
    }
}
