/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.os.ServiceSpecificException
import android.system.keystore2.KeyEntryResponse
import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Security
import javax.crypto.Cipher
import org.bouncycastle.jce.provider.BouncyCastleProvider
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
        private const val PAD_RSA_OAEP = 2
        private const val PAD_RSA_PSS = 3
        private const val PAD_RSA_PKCS1_1_5_ENCRYPT = 4
        private const val PAD_RSA_PKCS1_1_5_SIGN = 5
        private const val DIGEST_NONE = 0
        private const val DIGEST_SHA_2_256 = 4
        private const val KM_ERROR_INVALID_INPUT_LENGTH = -21
        private const val KM_ERROR_UNSUPPORTED_PADDING_MODE = -10
        private const val ALGORITHM_EC = 3
        private const val ALGORITHM_AES = 32
        private const val PURPOSE_ENCRYPT = 0
        private const val PAD_PKCS7 = 64
        private const val BLOCK_MODE_ECB = 1
        private const val BLOCK_MODE_CBC = 2
        private const val DIGEST_SHA_2_224 = 3
        private const val DIGEST_SHA_2_512 = 6
        private const val KM_ERROR_UNSUPPORTED_BLOCK_MODE = -7
        private const val KM_ERROR_INCOMPATIBLE_BLOCK_MODE = -8
        private const val KM_ERROR_INCOMPATIBLE_PADDING_MODE = -11
        private const val KM_ERROR_UNSUPPORTED_DIGEST = -12
        private const val KM_ERROR_INCOMPATIBLE_DIGEST = -13
        private const val KM_ERROR_INCOMPATIBLE_MGF_DIGEST = -78
        private const val KM_ERROR_INVALID_ARGUMENT = -38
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

    /**
     * KeyMint VTS (hardware/interfaces security/keymint/aidl/vts/functional/KeyMintTest.cpp) and AOSP keymaster
     * OperationFactory::GetAndValidatePadding/GetAndValidateDigest (android_keymaster/operation.cpp),
     * BlockCipherOperationFactory::CreateOperation, RsaCryptingOperationFactory::GetAndValidateMgfDigest: a
     * padding, digest, block mode or MGF digest the begin request names but the key does not authorize is
     * INCOMPATIBLE_*; a value the request leaves out stays UNSUPPORTED_*.
     */
    @Test
    fun unauthorizedOperationParametersAreIncompatible() {
        fun rsa(purpose: Int, padding: Int, digest: Int, mgf: Int? = null) =
            KeyGenParameters(keySize = 2048, algorithm = ALGORITHM_RSA, purpose = mutableListOf(purpose),
                digest = mutableListOf(digest), padding = mutableListOf(padding),
                mgfDigest = mgf?.let { mutableListOf(it) } ?: mutableListOf())
        // SigningOperationsTest.RsaPaddingNoneDoesNotAllowOther
        assertEquals("unauthorized padding", KM_ERROR_INCOMPATIBLE_PADDING_MODE, authorizeOperation(rsa(PURPOSE_SIGN, PAD_NONE, DIGEST_NONE),
            OpRequest(purpose = PURPOSE_SIGN, digest = DIGEST_NONE, digestSpecified = true, padding = PAD_RSA_PKCS1_1_5_SIGN)))
        // operation.cpp GetAndValidateDigest: specified, not authorized
        assertEquals("unauthorized digest", KM_ERROR_INCOMPATIBLE_DIGEST, authorizeOperation(rsa(PURPOSE_SIGN, PAD_RSA_PSS, DIGEST_SHA_2_256),
            OpRequest(purpose = PURPOSE_SIGN, digest = DIGEST_SHA_2_512, digestSpecified = true, padding = PAD_RSA_PSS)))
        // SigningOperationsTest.RsaNoDigest
        assertEquals("PSS with digest NONE", KM_ERROR_INCOMPATIBLE_DIGEST, authorizeOperation(rsa(PURPOSE_SIGN, PAD_RSA_PSS, DIGEST_NONE),
            OpRequest(purpose = PURPOSE_SIGN, digest = DIGEST_NONE, digestSpecified = true, padding = PAD_RSA_PSS)))
        assertEquals("PSS without a digest", KM_ERROR_UNSUPPORTED_DIGEST, authorizeOperation(rsa(PURPOSE_SIGN, PAD_RSA_PSS, DIGEST_NONE),
            OpRequest(purpose = PURPOSE_SIGN, padding = PAD_RSA_PSS)))
        // EncryptionOperationsTest.RsaOaepInvalidDigest
        assertEquals("OAEP with digest NONE", KM_ERROR_INCOMPATIBLE_DIGEST, authorizeOperation(rsa(PURPOSE_DECRYPT, PAD_RSA_OAEP, DIGEST_NONE),
            OpRequest(purpose = PURPOSE_DECRYPT, digest = DIGEST_NONE, digestSpecified = true, padding = PAD_RSA_OAEP)))
        // EncryptionOperationsTest.RsaOaepWithMGFIncompatibleDigest
        assertEquals("unauthorized MGF digest", KM_ERROR_INCOMPATIBLE_MGF_DIGEST,
            authorizeOperation(rsa(PURPOSE_DECRYPT, PAD_RSA_OAEP, DIGEST_SHA_2_256, DIGEST_SHA_2_256),
                OpRequest(purpose = PURPOSE_DECRYPT, digest = DIGEST_SHA_2_256, digestSpecified = true, padding = PAD_RSA_OAEP,
                    mgfDigest = DIGEST_SHA_2_224, mgfDigestSpecified = true)))
        // EncryptionOperationsTest.AesWrongMode / AesWrongPadding
        val aes = KeyGenParameters(keySize = 128, algorithm = ALGORITHM_AES, purpose = mutableListOf(PURPOSE_ENCRYPT),
            blockMode = mutableListOf(BLOCK_MODE_CBC), padding = mutableListOf(PAD_NONE))
        assertEquals("unauthorized block mode", KM_ERROR_INCOMPATIBLE_BLOCK_MODE,
            authorizeOperation(aes, OpRequest(purpose = PURPOSE_ENCRYPT, blockMode = BLOCK_MODE_ECB, padding = PAD_NONE)))
        assertEquals("unauthorized AES padding", KM_ERROR_INCOMPATIBLE_PADDING_MODE,
            authorizeOperation(aes, OpRequest(purpose = PURPOSE_ENCRYPT, blockMode = BLOCK_MODE_CBC, padding = PAD_PKCS7)))
        assertEquals("no block mode", KM_ERROR_UNSUPPORTED_BLOCK_MODE,
            authorizeOperation(aes, OpRequest(purpose = PURPOSE_ENCRYPT, padding = PAD_NONE)))
        assertNull("authorized AES", authorizeOperation(aes, OpRequest(purpose = PURPOSE_ENCRYPT, blockMode = BLOCK_MODE_CBC, padding = PAD_NONE)))
    }

    /**
     * BoringSSL rsa_impl.cc.inc (private transform: BN_ucmp(f, n) >= 0 -> RSA_R_DATA_TOO_LARGE_FOR_MODULUS) and AOSP
     * keymaster openssl_err.cpp TranslateRsaError (-> INVALID_ARGUMENT): unpadded RSA input of the key size whose value
     * is not below the modulus.
     */
    @Test
    fun unpaddedInputNotBelowTheModulusIsInvalidArgument() {
        val tooLarge = ByteArray(KEY_BYTES) { 0xff.toByte() }
        assertEquals("raw sign", KM_ERROR_INVALID_ARGUMENT, errorOf { op(PURPOSE_SIGN, PAD_NONE, DIGEST_NONE).finish(tooLarge, null) })
        assertEquals("raw decrypt", KM_ERROR_INVALID_ARGUMENT, errorOf { op(PURPOSE_DECRYPT, PAD_NONE, DIGEST_NONE).finish(tooLarge, null) })
        val split = op(PURPOSE_DECRYPT, PAD_NONE, DIGEST_NONE)
        split.update(tooLarge.copyOf(100))
        assertEquals("raw decrypt over update and finish", KM_ERROR_INVALID_ARGUMENT, errorOf { split.finish(tooLarge.copyOf(KEY_BYTES - 100), null) })
    }

    /**
     * KeyMint VTS SigningOperationsTest.EcdsaNoDigestHugeData: ECDSA signing with Digest NONE succeeds; AOSP
     * EcdsaOperation::StoreData signs the first key-size bytes of the input and drops the rest.
     */
    @Test
    fun undigestedEcdsaSignIsServed() {
        val ecKeys = KeyPairGenerator.getInstance("EC").apply { initialize(java.security.spec.ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val params = KeyGenParameters(keySize = 256, algorithm = ALGORITHM_EC, purpose = mutableListOf(PURPOSE_SIGN), digest = mutableListOf(DIGEST_NONE))
        val request = OpRequest(purpose = PURPOSE_SIGN, digest = DIGEST_NONE, digestSpecified = true)
        assertNull("authorize", authorizeOperation(params, request))
        // EcdsaOperationFactory::CreateOperation: GetAndValidateDigest with require_explicit_digest
        assertEquals("no digest tag", KM_ERROR_UNSUPPORTED_DIGEST, authorizeOperation(params, OpRequest(purpose = PURPOSE_SIGN)))
        val message = ByteArray(1024) { 'a'.code.toByte() }
        val signer = SoftwareOperationBinder.create(SecurityLevelInterceptor.Info(ecKeys, null, KeyEntryResponse(), params), request, null)
        signer.update(message.copyOf(10))
        val signature = signer.finish(message.copyOfRange(10, message.size), null)!!
        val verifier = java.security.Signature.getInstance("NONEwithECDSA", BouncyCastleProvider.PROVIDER_NAME)
        verifier.initVerify(ecKeys.public)
        verifier.update(message, 0, 32)
        assertEquals("signature over the first 32 bytes verifies", true, verifier.verify(signature))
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

    /**
     * AOSP keymaster (km_openssl/rsa_operation.cpp, RsaCryptingOperationFactory::CreateRsaOperation): RSA
     * en/decryption takes PaddingMode NONE, OAEP or PKCS#1 v1.5 encryption; any other padding is
     * UNSUPPORTED_PADDING_MODE at begin, before any digest check. begin runs authorizeOperation before create().
     */
    @Test
    fun decryptWithASignaturePaddingIsUnsupported() {
        fun authorize(padding: Int, digest: Int): Int? {
            val params = KeyGenParameters(keySize = 2048, algorithm = ALGORITHM_RSA, purpose = mutableListOf(PURPOSE_DECRYPT))
            return authorizeOperation(params, OpRequest(purpose = PURPOSE_DECRYPT, digest = digest, digestSpecified = true, padding = padding))
        }
        for (padding in intArrayOf(PAD_RSA_PSS, PAD_RSA_PKCS1_1_5_SIGN)) {
            for (digest in intArrayOf(DIGEST_NONE, DIGEST_SHA_2_256)) {
                assertEquals("decrypt with padding $padding digest $digest", KM_ERROR_UNSUPPORTED_PADDING_MODE, authorize(padding, digest))
            }
        }
        assertNull("decrypt with padding NONE", authorize(PAD_NONE, DIGEST_NONE))
    }

    @Test
    fun decryptUpdateLimitIsTheKeySize() {
        val decrypt = op(PURPOSE_DECRYPT, PAD_NONE, DIGEST_NONE)
        assertEquals("decrypt update past the key size", KM_ERROR_INVALID_INPUT_LENGTH, errorOf { decrypt.update(ByteArray(KEY_BYTES + 1)) })
    }

    /**
     * AOSP keymaster (km_openssl/rsa_operation.cpp, RsaDigestingOperationFactory::SupportedPaddingModes):
     * RSA signing takes PaddingMode NONE, PKCS#1 v1.5 signature or PSS; OperationFactory::GetAndValidatePadding
     * answers any other padding with UNSUPPORTED_PADDING_MODE before the digest is looked at.
     */
    @Test
    fun signWithAnEncryptionPaddingIsUnsupported() {
        fun authorize(padding: Int, digest: Int): Int? {
            val params = KeyGenParameters(keySize = 2048, algorithm = ALGORITHM_RSA, purpose = mutableListOf(PURPOSE_SIGN))
            return authorizeOperation(params, OpRequest(purpose = PURPOSE_SIGN, digest = digest, digestSpecified = true, padding = padding))
        }
        for (padding in intArrayOf(PAD_RSA_OAEP, PAD_RSA_PKCS1_1_5_ENCRYPT)) {
            for (digest in intArrayOf(DIGEST_NONE, DIGEST_SHA_2_256)) {
                assertEquals("sign with padding $padding digest $digest", KM_ERROR_UNSUPPORTED_PADDING_MODE, authorize(padding, digest))
            }
        }
        for (padding in intArrayOf(PAD_RSA_PKCS1_1_5_SIGN, PAD_RSA_PSS)) {
            assertNull("sign with padding $padding", authorize(padding, DIGEST_SHA_2_256))
        }
        assertNull("sign with padding NONE", authorize(PAD_NONE, DIGEST_NONE))
    }

    /**
     * AOSP keymaster (km_openssl/rsa_operation.cpp, RsaSignOperation::SignUndigested): PaddingMode NONE with
     * Digest NONE zero-pads the input on the left to the key size and applies the private key with
     * RSA_NO_PADDING, so the public key turns the signature back into that block.
     */
    @Test
    fun undigestedUnpaddedSignIsRawRsa() {
        val message = ByteArray(32) { (it + 1).toByte() }
        val signature = op(PURPOSE_SIGN, PAD_NONE, DIGEST_NONE).finish(message, null)!!
        assertEquals("signature size", KEY_BYTES, signature.size)
        val block = Cipher.getInstance("RSA/ECB/NoPadding", BouncyCastleProvider.PROVIDER_NAME)
            .apply { init(Cipher.DECRYPT_MODE, keyPair.public) }
            .doFinal(signature)
        // the block as a number is the message as a number (leading zero bytes carry no value)
        assertEquals("public key applied to the signature", BigInteger(1, message), BigInteger(1, block))
        val tooLong = op(PURPOSE_SIGN, PAD_NONE, DIGEST_NONE)
        assertEquals("finish past the key size", KM_ERROR_INVALID_INPUT_LENGTH, errorOf { tooLong.finish(ByteArray(KEY_BYTES + 1), null) })
    }
}
