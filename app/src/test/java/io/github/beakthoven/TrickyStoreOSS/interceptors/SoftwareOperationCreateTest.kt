/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.os.ServiceSpecificException
import android.system.keystore2.KeyEntryResponse
import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Security
import javax.crypto.Cipher
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.BeforeClass
import org.junit.Test

/**
 * F47 wiring in SoftwareOperationBinder.create(): which RSA operations get an input limit and its size
 * (modulus bytes; minus 11 for undigested PKCS#1 v1.5 signing). Operations are built through create()
 * as the security-level interceptor does, with stand-ins for the hidden IKeystoreOperation and
 * KeyEntryResponse.
 */
class SoftwareOperationCreateTest {
    companion object {
        // keymint / KeymasterDefs values (inlined in the app; the hidden classes are not on the test classpath)
        private const val ALGORITHM_RSA = 1
        private const val PURPOSE_DECRYPT = 1
        private const val PURPOSE_SIGN = 2
        private const val PAD_NONE = 1
        private const val PAD_RSA_PKCS1_1_5_ENCRYPT = 4
        private const val PAD_RSA_PKCS1_1_5_SIGN = 5
        private const val DIGEST_NONE = 0
        private const val DIGEST_SHA_2_256 = 4
        private const val KM_ERROR_INVALID_INPUT_LENGTH = -21
        private const val KM_ERROR_VERIFICATION_FAILED = -30
        private const val KEY_BYTES = 256 // 2048-bit test key
        private lateinit var keyPair: KeyPair

        @BeforeClass
        @JvmStatic
        fun setUp() {
            Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
            Security.addProvider(BouncyCastleProvider())
            keyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        }

        private fun op(purpose: Int, padding: Int, digest: Int): SoftwareOperationBinder {
            val params = KeyGenParameters(
                keySize = 2048,
                algorithm = ALGORITHM_RSA,
                purpose = mutableListOf(purpose),
                digest = mutableListOf(digest),
                padding = mutableListOf(padding),
            )
            return SoftwareOperationBinder.create(
                SecurityLevelInterceptor.Info(keyPair, null, KeyEntryResponse(), params),
                OpRequest(purpose = purpose, digest = digest, digestSpecified = true, padding = padding),
                null,
            )
        }

        /** The error code the call ends with, or null when it returns. */
        private fun errorOf(call: () -> Any?): Int? =
            try {
                call()
                null
            } catch (e: ServiceSpecificException) {
                e.errorCode
            }
    }

    @Test
    fun undigestedPkcs1SignLimitIsKeyBytesMinusEleven() {
        val tooLong = op(PURPOSE_SIGN, PAD_RSA_PKCS1_1_5_SIGN, DIGEST_NONE)
        assertEquals("finish of key size - 10 bytes", KM_ERROR_INVALID_INPUT_LENGTH, errorOf { tooLong.finish(ByteArray(KEY_BYTES - 10), null) })
        val fits = op(PURPOSE_SIGN, PAD_RSA_PKCS1_1_5_SIGN, DIGEST_NONE)
        assertEquals("signature size", KEY_BYTES, fits.finish(ByteArray(KEY_BYTES - 11), null)!!.size)
        val update = op(PURPOSE_SIGN, PAD_RSA_PKCS1_1_5_SIGN, DIGEST_NONE)
        assertNull("update of the key size", errorOf { update.update(ByteArray(KEY_BYTES)) })
        assertEquals("update past the key size", KM_ERROR_INVALID_INPUT_LENGTH, errorOf { update.update(ByteArray(1)) })
    }

    @Test
    fun digestedSignHasNoInputLimit() {
        val signer = op(PURPOSE_SIGN, PAD_RSA_PKCS1_1_5_SIGN, DIGEST_SHA_2_256)
        signer.update(ByteArray(4 * KEY_BYTES))
        assertEquals("signature size", KEY_BYTES, signer.finish(ByteArray(KEY_BYTES), null)!!.size)
    }

    @Test
    fun decryptUpdateLimitIsTheKeySize() {
        val decrypt = op(PURPOSE_DECRYPT, PAD_NONE, DIGEST_NONE)
        assertEquals("decrypt update past the key size", KM_ERROR_INVALID_INPUT_LENGTH, errorOf { decrypt.update(ByteArray(KEY_BYTES + 1)) })
    }

    /** IKeyMintOperation.aidl, PaddingMode::NONE: decryption data must be exactly as long as the key. */
    @Test
    fun unpaddedDecryptRejectsInputShorterThanTheKey() {
        val decrypt = op(PURPOSE_DECRYPT, PAD_NONE, DIGEST_NONE)
        decrypt.update(ByteArray(3))
        assertEquals("unpadded decrypt of key size - 1 bytes", KM_ERROR_INVALID_INPUT_LENGTH, errorOf { decrypt.finish(ByteArray(KEY_BYTES - 4), null) })
    }

    @Test
    fun unpaddedDecryptOfTheKeySizeSplitOverUpdateAndFinish() {
        val message = ByteArray(KEY_BYTES) { (it % 251).toByte() }.also { it[0] = 0 }
        val ciphertext = Cipher.getInstance("RSA/ECB/NoPadding").apply { init(Cipher.ENCRYPT_MODE, keyPair.public) }.doFinal(message)
        val decrypt = op(PURPOSE_DECRYPT, PAD_NONE, DIGEST_NONE)
        val head = decrypt.update(ciphertext.copyOfRange(0, 100)) ?: ByteArray(0)
        val tail = decrypt.finish(ciphertext.copyOfRange(100, KEY_BYTES), null)!!
        assertArrayEquals(message, head + tail)
    }

    /** The exact-length rule is PaddingMode::NONE only: a short padded ciphertext keeps its error code. */
    @Test
    fun paddedDecryptOfShortInputKeepsItsErrorCode() {
        val decrypt = op(PURPOSE_DECRYPT, PAD_RSA_PKCS1_1_5_ENCRYPT, DIGEST_NONE)
        assertEquals("PKCS#1 decrypt of 5 bytes", KM_ERROR_VERIFICATION_FAILED, errorOf { decrypt.finish(ByteArray(5), null) })
    }
}
