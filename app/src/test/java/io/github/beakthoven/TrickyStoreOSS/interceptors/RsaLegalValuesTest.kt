/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import java.security.interfaces.RSAPublicKey
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class RsaLegalValuesTest {
    @get:Rule internal val lab = KeystoreLab()

    private fun makes(size: Int, exponent: Long) {
        val app = lab.app()
        val what = "RSA $size exponent $exponent"
        val answer = lab.generate(app, "key", rsa(size, exponent))
        assertEquals("$what: $answer", null, answer.error)
        val key = leafOf(answer.metadata()).publicKey as RSAPublicKey
        assertEquals(what, size, key.modulus.bitLength())
        assertEquals(what, exponent, key.publicExponent.toLong())
        lab.assertWorks(what, app, byAlias("key"), key, operationParams(padding = PKCS1_SIGN))
    }

    @Test fun oddExponentsGiveAKey() = listOf(5L, 17L, 257L, 65539L, 4294967297L).forEach { makes(1024, it) }

    @Test fun multiplesOfEightGiveAKey() = listOf(520, 1032, 1536, 2056).forEach { makes(it, 65537) }

    @Test fun otherSizesInTheRangeAreRefused() {
        val app = lab.app()
        for (size in listOf(513, 1025, 2047, 2052, 4095)) {
            val answer = within(5000) { lab.generate(app, "key", rsa(size, 65537)) }
            assertEquals("size $size: $answer", KM_ERROR_UNSUPPORTED_KEY_SIZE, answer?.error)
        }
    }
}
