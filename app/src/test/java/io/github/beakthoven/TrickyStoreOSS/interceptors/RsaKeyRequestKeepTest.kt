/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.hardware.security.keymint.KeyParameter
import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/** generateKey requests the module answers with a key, or passes to keystore2, whatever it refuses. */
class RsaKeyRequestKeepTest {
    @get:Rule internal val lab = KeystoreLab()

    private val rsaSigning = operationParams(padding = PKCS1_SIGN)

    private fun assertRsaKey(app: Int, size: Int, exponent: Long?) {
        val what = "RSA $size, exponent $exponent"
        val key = lab.newKey(app, what, rsa(size, exponent)) as RSAPublicKey
        assertEquals(what, size, key.modulus.bitLength())
        assertEquals(what, exponent ?: 65537L, key.publicExponent.toLong())
        lab.assertWorks(what, app, byAlias(what), key, rsaSigning)
    }

    @Test
    fun everyUsualSizeGivesAKey() {
        val app = lab.app()
        for (size in listOf(512, 768, 1024, 2048, 3072, 4096)) assertRsaKey(app, size, 65537)
    }

    @Test
    fun exponentThreeAndNoExponentGiveAKey() {
        val app = lab.app()
        for (size in listOf(512, 768, 1024, 2048)) for (exponent in listOf(3L, null)) assertRsaKey(app, size, exponent)
    }

    @Test
    fun everyWayToAnAttestedRsaKeyGivesAKey() {
        val app = lab.app()
        lab.permissionsGranted = true
        val attestKey = lab.newKey(app, "attest key", rsa(1024, 65537, purpose = ATTEST_KEY, challenge = false))
        val signed = lab.generate(app, "signed", rsa(1024, 65537), attestKey = byAlias("attest key"))
        assertEquals("signed by the app's attest key: $signed", null, signed.error)
        leafOf(signed.metadata()).verify(attestKey)
        lab.newKey(app, "device id", rsa(1024, 65537, serialNumber(), challenge = false))
        val strongBox = lab.newKey(app, "strongbox", rsa(2048, 65537), at = lab.strongBox)
        lab.assertWorks("StrongBox", app, byAlias("strongbox"), strongBox, rsaSigning)
    }

    /** The size of an EC key may be missing (the curve names it), is smaller than any RSA size, and has no exponent. */
    @Test
    fun ecKeysAreMade() {
        val app = lab.app()
        // size and keymint EcCurve of the request, field size of the key
        for ((size, curve, bits) in listOf(
            Triple(256, P_256, 256), Triple(null, P_256, 256),
            Triple(224, 0, 224), Triple(384, 2, 384), Triple(521, 3, 521), Triple(null, 3, 521),
        )) {
            val what = "EC size $size curve $curve"
            val key = lab.newKey(app, what, ec(size, curve)) as ECPublicKey
            assertEquals(what, bits, key.params.curve.field.fieldSize)
            // the JDK's own provider, which an operation uses in a unit test, has no P-224
            if (bits != 224) lab.assertWorks(what, app, byAlias(what), key)
        }
    }

    @Test
    fun requestsForKeystore2StillReachIt() {
        fun assertForwarded(what: String, app: Int, params: Array<KeyParameter>) =
            assertFalse("$what: answered by the module", lab.generate(app, what, params).fromModule)
        val app = lab.app()
        for (size in listOf(1024, 2048, 4096)) assertForwarded("RSA $size without a challenge", app, rsa(size, 65537, challenge = false))
        assertForwarded("RSA decryption key", app, rsa(2048, 65537, purpose = DECRYPT, challenge = false, padding = PKCS1_ENCRYPT))
        assertForwarded("EC without a challenge", app, ec(challenge = false))
        for (size in listOf(128, 256)) assertForwarded("AES $size", app, keyParams(AES, size, challenge = false))
        assertForwarded("HMAC", app, keyParams(HMAC, 256, challenge = false))
        assertForwarded("leaf-hack app, RSA with a challenge", lab.app(PkgConfig.Mode.LEAF_HACK), rsa(2048, 65537))
        assertForwarded("app not listed, RSA with a challenge", lab.app(null), rsa(2048, 65537))
    }

    @Test
    fun aRefusedRequestLeavesTheOlderKeyAlone() {
        val app = lab.app()
        val grantee = lab.app(null)
        val older = lab.newKey(app, "key")
        val grant = lab.newGrant(app, byAlias("key"), grantee)
        for ((size, exponent) in listOf(0 to 65537L, -1 to 65537L, 2048 to 0L, 2048 to 2L)) {
            val answer = lab.generate(app, "key", rsa(size, exponent))
            assertTrue("RSA $size exponent $exponent: $answer", answer.fromModule && answer.error != null)
            lab.assertWorks("after RSA $size exponent $exponent", app, byAlias("key"), older)
            lab.assertWorks("its grant after RSA $size exponent $exponent", grantee, grant, older)
        }
        lab.restart()
        lab.assertWorks("after a restart", app, byAlias("key"), older)
    }

    @Test
    fun aRefusedRequestLeavesNoKeyBehind() {
        val app = lab.app()
        lab.generate(app, "key", rsa(0, 65537))
        lab.assertFindsNothing("alias of a refused request", app, byAlias("key"))
        lab.restart()
        lab.assertFindsNothing("alias of a refused request after a restart", app, byAlias("key"))
        lab.assertWorks("the next request", app, byAlias("key"), lab.newKey(app, "key", rsa(1024, 65537)), rsaSigning)
    }

    @Test
    fun severalRequestsAtOnceEachGetTheirKey() {
        val app = lab.app()
        lab.newKey(app, "first") // makes the app's directory, which two first keys at once may both try to make
        val keys = together(8) { n -> lab.newKey(app, "key $n", rsa(1024, 65537)) }
        keys.forEachIndexed { n, key -> lab.assertWorks("key $n", app, byAlias("key $n"), key, rsaSigning) }
        // the same alias from several threads: one of the keys stays, whole
        val rivals = together(4) { lab.newKey(app, "one alias", rsa(1024, 65537)) }
        val left = leafOf(lab.getKeyEntry(app, byAlias("one alias")).keyEntry()).publicKey
        assertTrue("the alias holds none of the keys made for it", left in rivals)
        lab.assertWorks("one alias", app, byAlias("one alias"), left, rsaSigning)
    }
}
