/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.hardware.security.keymint.KeyParameter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * generateKey for an RSA key no device makes: answered at once, with the error the KeyMint reference gives (AOSP
 * system/keymaster km_openssl/rsa_key_factory.cpp: an exponent below 3 or even is INVALID_ARGUMENT; no size, a size
 * above 4096 bits or not a multiple of 8 is UNSUPPORTED_KEY_SIZE). The computation for such a request may never end,
 * and it holds a binder thread of the daemon and one of keystore2. Each call has a limit of its own, and a test stops
 * at the first call that exceeds it, so that one computation at most is left behind.
 */
class RsaKeyRequestLimitTest {
    private companion object {
        const val AT_ONCE_MS = 5_000L
    }

    @get:Rule internal val lab = KeystoreLab()

    private fun check(cases: List<Triple<String, Set<Int>, () -> Answer>>) {
        val wrong = ArrayList<String>()
        for ((what, errors, request) in cases) {
            val answer = within(AT_ONCE_MS, request)
            if (answer == null) {
                wrong += "$what: no answer after ${AT_ONCE_MS / 1000} s"
                break
            }
            if (!answer.fromModule || answer.error !in errors) wrong += "$what: $answer instead of error ${errors.joinToString(" or ")}"
        }
        assertTrue(wrong.joinToString("\n", "\n"), wrong.isEmpty())
    }

    @Test
    fun impossibleExponentIsRefusedAtOnce() {
        val app = lab.app()
        val older = lab.newKey(app, "key")
        check(listOf(0L, -1L, 2L, 4L, 65536L, 65538L, Long.MIN_VALUE, 1L).map { e ->
            Triple("exponent $e", setOf(KM_ERROR_INVALID_ARGUMENT)) { lab.generate(app, "key", rsa(2048, e)) }
        })
        lab.assertWorks("the older key under the alias", app, byAlias("key"), older)
    }

    @Test
    fun impossibleSizeIsRefusedAtOnce() {
        val app = lab.app()
        val older = lab.newKey(app, "key")
        check(listOf(null, 0, -1, Int.MIN_VALUE, 1, 511, 32768, 16384, 8192, 4097, Int.MAX_VALUE).map { size ->
            Triple("size $size", setOf(KM_ERROR_UNSUPPORTED_KEY_SIZE)) { lab.generate(app, "key", rsa(size, 65537)) }
        } + Triple("size 32768 and exponent 1", setOf(KM_ERROR_UNSUPPORTED_KEY_SIZE, KM_ERROR_INVALID_ARGUMENT)) {
            lab.generate(app, "key", rsa(32768, 1))
        })
        lab.assertWorks("the older key under the alias", app, byAlias("key"), older)
    }

    /** A challenge is not the only thing that makes the module compute the key itself. */
    @Test
    fun everyRequestTheModuleAnswersItselfIsChecked() {
        val app = lab.app()
        lab.permissionsGranted = true
        lab.newKey(app, "attest key", ec(purpose = ATTEST_KEY))
        val ways = listOf<Pair<String, (Int, Long) -> Answer>>(
            "attest key without a challenge" to { size, e ->
                lab.generate(app, "a", rsa(size, e, purpose = ATTEST_KEY, challenge = false))
            },
            "signed by the app's attest key" to { size, e ->
                lab.generate(app, "b", rsa(size, e, challenge = false), attestKey = byAlias("attest key"))
            },
            "device id attestation" to { size, e -> lab.generate(app, "c", rsa(size, e, serialNumber(), challenge = false)) },
            "StrongBox" to { size, e -> lab.generate(app, "d", rsa(size, e), at = lab.strongBox) },
        )
        check(ways.flatMap { (way, request) ->
            listOf(
                Triple("$way, size 0", setOf(KM_ERROR_UNSUPPORTED_KEY_SIZE)) { request(0, 65537) },
                Triple("$way, exponent 2", setOf(KM_ERROR_INVALID_ARGUMENT)) { request(2048, 2) },
            )
        } + ways.flatMap { (way, request) ->
            listOf(
                Triple("$way, exponent 1", setOf(KM_ERROR_INVALID_ARGUMENT)) { request(1024, 1) },
                Triple("$way, size 32768", setOf(KM_ERROR_UNSUPPORTED_KEY_SIZE)) { request(32768, 65537) },
            )
        })
    }
}
