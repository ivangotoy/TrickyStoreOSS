/*
 * Copyright 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.hardware.security.keymint.Algorithm
import android.hardware.security.keymint.KeyParameter
import android.hardware.security.keymint.KeyParameterValue
import android.hardware.security.keymint.KeyPurpose
import android.hardware.security.keymint.Tag
import android.os.RemoteException
import android.os.ServiceSpecificException
import android.security.keymaster.KeymasterDefs
import android.system.keystore2.IKeystoreOperation
import android.system.keystore2.ResponseCode
import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters
import java.security.Key
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

private const val MAX_RECEIVE_DATA = 0x8000

internal class OpRequest(
    val purpose: Int = -1,
    val digest: Int = 0,
    val digestSpecified: Boolean = false,
    val padding: Int = 0,
    val blockMode: Int = 0,
    val nonce: ByteArray? = null,
    val macLength: Int? = null,
    val mgfDigest: Int = 0,
    val mgfDigestSpecified: Boolean = false,
) {
    companion object {
        fun parse(params: Array<KeyParameter>): OpRequest {
            var purpose = -1
            var digest = 0
            var digestSpecified = false
            var padding = 0
            var blockMode = 0
            var nonce: ByteArray? = null
            var macLength: Int? = null
            var mgfDigest = 0
            var mgfDigestSpecified = false
            for (p in params) {
                try {
                    val v = p.value
                    when (p.tag) {
                        Tag.PURPOSE -> purpose = v.keyPurpose
                        Tag.DIGEST -> {
                            digest = v.digest
                            digestSpecified = true
                        }
                        Tag.PADDING -> padding = v.paddingMode
                        Tag.BLOCK_MODE -> blockMode = v.blockMode
                        Tag.NONCE -> nonce = v.blob
                        Tag.MAC_LENGTH -> macLength = v.integer
                        Tag.RSA_OAEP_MGF_DIGEST -> {
                            mgfDigest = v.digest
                            mgfDigestSpecified = true
                        }
                    }
                } catch (_: Exception) {}
            }
            return OpRequest(purpose, digest, digestSpecified, padding, blockMode, nonce, macLength, mgfDigest, mgfDigestSpecified)
        }
    }
}

private fun digestNameOrNull(digest: Int): String? =
    when (digest) {
        KeymasterDefs.KM_DIGEST_NONE -> "NONE"
        KeymasterDefs.KM_DIGEST_SHA1 -> "SHA1"
        KeymasterDefs.KM_DIGEST_SHA_2_224 -> "SHA224"
        KeymasterDefs.KM_DIGEST_SHA_2_256 -> "SHA256"
        KeymasterDefs.KM_DIGEST_SHA_2_384 -> "SHA384"
        KeymasterDefs.KM_DIGEST_SHA_2_512 -> "SHA512"
        else -> null
    }

private fun mgf1ParameterSpecOrNull(digest: Int): MGF1ParameterSpec? =
    when (digest) {
        KeymasterDefs.KM_DIGEST_SHA1 -> MGF1ParameterSpec.SHA1
        KeymasterDefs.KM_DIGEST_SHA_2_224 -> MGF1ParameterSpec.SHA224
        KeymasterDefs.KM_DIGEST_SHA_2_256 -> MGF1ParameterSpec.SHA256
        KeymasterDefs.KM_DIGEST_SHA_2_384 -> MGF1ParameterSpec.SHA384
        KeymasterDefs.KM_DIGEST_SHA_2_512 -> MGF1ParameterSpec.SHA512
        else -> null
    }

private data class EffectiveOperationParameters(
    val padding: Int,
    val digest: Int,
    val mgfDigest: Int,
    val digestError: Int? = null,
    val mgfDigestError: Int? = null,
)

private fun effectiveOperationParameters(
    keyParams: KeyGenParameters,
    op: OpRequest,
    purpose: Int = op.purpose,
): EffectiveOperationParameters {
    val padding = op.padding.takeIf { it != 0 } ?: keyParams.padding.firstOrNull() ?: KeymasterDefs.KM_PAD_NONE
    val digest =
        if (op.digestSpecified) op.digest
        else if (keyParams.algorithm == Algorithm.RSA && padding == KeymasterDefs.KM_PAD_RSA_OAEP)
            KeymasterDefs.KM_DIGEST_SHA1
        else keyParams.digest.firstOrNull() ?: KeymasterDefs.KM_DIGEST_NONE
    val mgfDigest = if (op.mgfDigestSpecified) op.mgfDigest else KeymasterDefs.KM_DIGEST_SHA1
    val usesDigest = purpose == KeyPurpose.SIGN || (keyParams.algorithm == Algorithm.RSA && padding == KeymasterDefs.KM_PAD_RSA_OAEP)
    // KeyMint VTS / AOSP OperationFactory: a value the request names but the key or the padding does not allow is
    // INCOMPATIBLE_*, a missing or unknown one UNSUPPORTED_*
    val digestError =
        if (usesDigest && digestNameOrNull(digest) == null) KeymasterDefs.KM_ERROR_UNSUPPORTED_DIGEST
        else if (
            (usesDigest && digest == KeymasterDefs.KM_DIGEST_NONE &&
                !(keyParams.algorithm == Algorithm.RSA && purpose == KeyPurpose.SIGN && padding != KeymasterDefs.KM_PAD_RSA_PSS) &&
                // ECDSA signs undigested input when the request names Digest NONE (AOSP EcdsaOperationFactory requires
                // an explicit digest)
                !(keyParams.algorithm == Algorithm.EC && purpose == KeyPurpose.SIGN && op.digestSpecified)) ||
                (keyParams.algorithm == Algorithm.RSA && padding == KeymasterDefs.KM_PAD_RSA_PSS && digest == KeymasterDefs.KM_DIGEST_NONE)
        )
            if (op.digestSpecified) KeymasterDefs.KM_ERROR_INCOMPATIBLE_DIGEST else KeymasterDefs.KM_ERROR_UNSUPPORTED_DIGEST
        else if (usesDigest && keyParams.digest.isNotEmpty() && digest !in keyParams.digest)
            KeymasterDefs.KM_ERROR_INCOMPATIBLE_DIGEST
        else null
    val mgfDigestError =
        if (keyParams.algorithm != Algorithm.RSA || padding != KeymasterDefs.KM_PAD_RSA_OAEP) null
        else if (mgf1ParameterSpecOrNull(mgfDigest) == null) KeymasterDefs.KM_ERROR_UNSUPPORTED_MGF_DIGEST
        else if (keyParams.mgfDigest.isNotEmpty() && mgfDigest !in keyParams.mgfDigest)
            if (op.mgfDigestSpecified) KeymasterDefs.KM_ERROR_INCOMPATIBLE_MGF_DIGEST else KeymasterDefs.KM_ERROR_UNSUPPORTED_MGF_DIGEST
        else null
    return EffectiveOperationParameters(padding, digest, mgfDigest, digestError, mgfDigestError)
}

internal fun authorizeOperation(keyParams: KeyGenParameters, op: OpRequest): Int? {
    val purpose = op.purpose
    if (purpose < 0) return KeymasterDefs.KM_ERROR_INVALID_ARGUMENT
    val isAsymmetric = keyParams.algorithm == Algorithm.EC || keyParams.algorithm == Algorithm.RSA
    if (isAsymmetric && (purpose == KeyPurpose.VERIFY || purpose == KeyPurpose.ENCRYPT))
        return KeymasterDefs.KM_ERROR_UNSUPPORTED_PURPOSE
    if (purpose == KeyPurpose.AGREE_KEY && keyParams.algorithm != Algorithm.EC)
        return KeymasterDefs.KM_ERROR_UNSUPPORTED_PURPOSE
    if (purpose !in keyParams.purpose) return KeymasterDefs.KM_ERROR_INCOMPATIBLE_PURPOSE
    val now = System.currentTimeMillis()
    keyParams.activeDateTime?.let { if (now < it) return KeymasterDefs.KM_ERROR_KEY_NOT_YET_VALID }
    if (purpose == KeyPurpose.SIGN || purpose == KeyPurpose.ENCRYPT)
        keyParams.originationExpireDateTime?.let { if (now > it) return KeymasterDefs.KM_ERROR_KEY_EXPIRED }
    if (purpose == KeyPurpose.DECRYPT || purpose == KeyPurpose.VERIFY)
        keyParams.usageExpireDateTime?.let { if (now > it) return KeymasterDefs.KM_ERROR_KEY_EXPIRED }
    if (
        op.nonce != null &&
            (purpose == KeyPurpose.ENCRYPT || purpose == KeyPurpose.SIGN) &&
            keyParams.callerNonce != true
    )
        return KeymasterDefs.KM_ERROR_CALLER_NONCE_PROHIBITED
    val effective = effectiveOperationParameters(keyParams, op, purpose)
    // AOSP keymaster RsaCryptingOperationFactory: RSA en/decryption takes NONE, OAEP or PKCS#1 v1.5 encryption
    // padding, checked before any digest (the software cipher would run any other as raw or PKCS#1)
    if (
        keyParams.algorithm == Algorithm.RSA && (purpose == KeyPurpose.ENCRYPT || purpose == KeyPurpose.DECRYPT) &&
            effective.padding != KeymasterDefs.KM_PAD_NONE && effective.padding != KeymasterDefs.KM_PAD_RSA_OAEP &&
            effective.padding != KeymasterDefs.KM_PAD_RSA_PKCS1_1_5_ENCRYPT
    )
        return KeymasterDefs.KM_ERROR_UNSUPPORTED_PADDING_MODE
    // RsaDigestingOperationFactory: RSA signing takes NONE, PKCS#1 v1.5 signature or PSS padding (the software
    // signature would run an encryption padding as PKCS#1 v1.5 signing)
    if (
        keyParams.algorithm == Algorithm.RSA && purpose == KeyPurpose.SIGN && effective.padding != KeymasterDefs.KM_PAD_NONE &&
            effective.padding != KeymasterDefs.KM_PAD_RSA_PKCS1_1_5_SIGN && effective.padding != KeymasterDefs.KM_PAD_RSA_PSS
    )
        return KeymasterDefs.KM_ERROR_UNSUPPORTED_PADDING_MODE
    if (keyParams.padding.isNotEmpty() && effective.padding !in keyParams.padding)
        return KeymasterDefs.KM_ERROR_INCOMPATIBLE_PADDING_MODE
    if (keyParams.blockMode.isNotEmpty() && op.blockMode !in keyParams.blockMode)
        return if (op.blockMode == 0) KeymasterDefs.KM_ERROR_UNSUPPORTED_BLOCK_MODE else KeymasterDefs.KM_ERROR_INCOMPATIBLE_BLOCK_MODE
    effective.digestError?.let { return it }
    effective.mgfDigestError?.let { return it }
    return null
}

private sealed interface OpEngine {
    val beginParameters: Array<KeyParameter>?
        get() = null

    fun update(data: ByteArray?): ByteArray? = null

    fun updateAad(data: ByteArray?) {
        throw ServiceSpecificException(KeymasterDefs.KM_ERROR_INVALID_TAG, "updateAad not supported")
    }

    fun finish(data: ByteArray?, signature: ByteArray?): ByteArray?
}

// KeyMint IKeyMintOperation: RSA input longer than the key -> INVALID_INPUT_LENGTH from update(), and finish()
// must consume all data or return INVALID_INPUT_LENGTH (providers would fail later with another error, or throw raw)
private class RsaInputLimit(private val updateMax: Int, private val finishMax: Int) {
    private var received = 0L

    fun onUpdate(data: ByteArray?) = add(data, updateMax)

    fun onFinish(data: ByteArray?) = add(data, finishMax)

    private fun add(data: ByteArray?, max: Int) {
        if (data != null) received += data.size
        if (received > max)
            throw ServiceSpecificException(KeymasterDefs.KM_ERROR_INVALID_INPUT_LENGTH, "Input longer than the RSA key allows")
    }
}

// BoringSSL RSA private transform: an unpadded input whose value is not below the modulus fails with
// RSA_R_DATA_TOO_LARGE_FOR_MODULUS, which the AOSP reference KeyMint (openssl_err.cpp TranslateRsaError) answers with
// INVALID_ARGUMENT; JCA providers throw various exceptions that finish() would report as VERIFICATION_FAILED
private fun requireBelowModulus(input: ByteArray, modulus: java.math.BigInteger?) {
    if (modulus != null && java.math.BigInteger(1, input) >= modulus)
        throw ServiceSpecificException(KeymasterDefs.KM_ERROR_INVALID_ARGUMENT, "Input is not below the RSA modulus")
}

private class SignatureEngine(
    private val signature: Signature,
    private val verify: Boolean,
    private val limit: RsaInputLimit? = null,
) : OpEngine {
    // undigested ECDSA (AOSP EcdsaOperation::StoreData): only the first keepBytes bytes are signed, the rest is
    // accepted and dropped (providers differ on longer raw input)
    var keepBytes: Int? = null
    private var kept = 0L

    private fun feed(data: ByteArray?) {
        if (data == null) return
        val keep = keepBytes
        val n = if (keep == null) data.size else minOf(data.size.toLong(), keep - kept).toInt()
        if (n > 0) signature.update(data, 0, n)
        kept += n
    }

    override fun update(data: ByteArray?): ByteArray? {
        limit?.onUpdate(data)
        feed(data)
        return null
    }

    override fun finish(data: ByteArray?, signature: ByteArray?): ByteArray? {
        limit?.onFinish(data)
        feed(data)
        return if (verify) {
            if (signature == null || !this.signature.verify(signature))
                throw ServiceSpecificException(
                    KeymasterDefs.KM_ERROR_VERIFICATION_FAILED,
                    "Signature verification failed",
                )
            null
        } else {
            this.signature.sign()
        }
    }
}

// undigested unpadded RSA signing (AOSP RsaSignOperation::SignUndigested): the input, zero-padded on the left to
// the key size, under the private key with no padding (a JCA NONEwithRSA signature would add PKCS#1 v1.5 padding)
private class RawRsaSignEngine(private val cipher: Cipher, private val keyBytes: Int) : OpEngine {
    var modulus: java.math.BigInteger? = null
    private val limit = RsaInputLimit(keyBytes, keyBytes)
    private val input = java.io.ByteArrayOutputStream()

    override fun update(data: ByteArray?): ByteArray? {
        limit.onUpdate(data)
        if (data != null) input.write(data)
        return null
    }

    override fun finish(data: ByteArray?, signature: ByteArray?): ByteArray? {
        limit.onFinish(data)
        if (data != null) input.write(data)
        val message = input.toByteArray()
        requireBelowModulus(message, modulus)
        val out = cipher.doFinal(ByteArray(keyBytes).also { message.copyInto(it, keyBytes - message.size) })
        return if (out.size >= keyBytes) out else ByteArray(keyBytes).also { out.copyInto(it, keyBytes - out.size) }
    }
}

private class MacEngine(private val mac: Mac, private val verify: Boolean) : OpEngine {
    override fun update(data: ByteArray?): ByteArray? {
        if (data != null) mac.update(data)
        return null
    }

    override fun finish(data: ByteArray?, signature: ByteArray?): ByteArray? {
        if (data != null) mac.update(data)
        val tag = mac.doFinal()
        return if (verify) {
            if (signature == null || !MessageDigest.isEqual(tag, signature))
                throw ServiceSpecificException(KeymasterDefs.KM_ERROR_VERIFICATION_FAILED, "HMAC verification failed")
            null
        } else {
            tag
        }
    }
}

private class CipherEngine(private val cipher: Cipher, private val limit: RsaInputLimit? = null) : OpEngine {
    override val beginParameters: Array<KeyParameter>? =
        cipher.iv?.let {
            arrayOf(
                KeyParameter().apply {
                    tag = Tag.NONCE
                    value = KeyParameterValue.blob(it)
                }
            )
        }

    // unpadded RSA decryption: the input is kept to compare it with the modulus at finish
    var modulus: java.math.BigInteger? = null
    private val unpaddedInput = java.io.ByteArrayOutputStream()

    override fun update(data: ByteArray?): ByteArray? {
        limit?.onUpdate(data)
        if (modulus != null && data != null) unpaddedInput.write(data)
        return data?.let { cipher.update(it) }
    }

    override fun updateAad(data: ByteArray?) {
        if (data != null) cipher.updateAAD(data)
    }

    override fun finish(data: ByteArray?, signature: ByteArray?): ByteArray? {
        limit?.onFinish(data)
        if (modulus != null) {
            if (data != null) unpaddedInput.write(data)
            requireBelowModulus(unpaddedInput.toByteArray(), modulus)
        }
        return if (data != null) cipher.doFinal(data) else cipher.doFinal()
    }
}

private class KeyAgreementEngine(private val agreement: KeyAgreement) : OpEngine {
    override fun finish(data: ByteArray?, signature: ByteArray?): ByteArray? {
        if (data != null) {
            val peerKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(data))
            agreement.doPhase(peerKey, true)
        }
        return agreement.generateSecret()
    }
}

internal class SoftwareOperationBinder
private constructor(
    private val engine: OpEngine,
    private val usageKey: SecurityLevelInterceptor.Key?,
    private val keyParams: KeyGenParameters,
) : IKeystoreOperation.Stub() {
    @Volatile private var active = true

    val beginParameters: Array<KeyParameter>?
        get() = engine.beginParameters

    @Throws(RemoteException::class)
    override fun update(input: ByteArray?): ByteArray? =
        synchronized(this) {
            checkActive()
            checkInput(input)
            try {
                engine.update(input)
            } catch (e: Throwable) {
                // keystore2 operation.rs discards an operation on any error; later calls get INVALID_OPERATION_HANDLE
                active = false
                throw e
            }
        }

    @Throws(RemoteException::class)
    override fun updateAad(aadInput: ByteArray?) =
        synchronized(this) {
            checkActive()
            checkInput(aadInput)
            try {
                engine.updateAad(aadInput)
            } catch (e: Throwable) {
                active = false
                throw e
            }
        }

    @Throws(RemoteException::class)
    override fun finish(input: ByteArray?, signature: ByteArray?): ByteArray? =
        synchronized(this) {
            checkActive()
            checkInput(input)
            try {
                val result = engine.finish(input, signature)
                consumeUsage()
                result
            } catch (e: ServiceSpecificException) {
                throw e
            } catch (e: AEADBadTagException) {
                throw ServiceSpecificException(
                    KeymasterDefs.KM_ERROR_VERIFICATION_FAILED,
                    "GCM tag verification failed",
                )
            } catch (e: javax.crypto.IllegalBlockSizeException) {
                // KeyMint IKeyMintOperation.finish: input that cannot be consumed -> INVALID_INPUT_LENGTH
                throw ServiceSpecificException(KeymasterDefs.KM_ERROR_INVALID_INPUT_LENGTH, "Invalid input length")
            } catch (e: javax.crypto.BadPaddingException) {
                // KeyMint: AES PKCS7 decryption without valid padding -> INVALID_ARGUMENT; other keys keep the old code
                if (keyParams.algorithm == Algorithm.AES) {
                    throw ServiceSpecificException(KeymasterDefs.KM_ERROR_INVALID_ARGUMENT, "Invalid padding")
                }
                throw ServiceSpecificException(KeymasterDefs.KM_ERROR_VERIFICATION_FAILED, e.message ?: "operation failed")
            } catch (e: Throwable) {
                throw ServiceSpecificException(
                    KeymasterDefs.KM_ERROR_VERIFICATION_FAILED,
                    e.message ?: "operation failed",
                )
            } finally {
                active = false
            }
        }

    @Throws(RemoteException::class) override fun abort() = synchronized(this) { active = false }

    private fun checkActive() {
        if (!active)
            throw ServiceSpecificException(
                KeymasterDefs.KM_ERROR_INVALID_OPERATION_HANDLE,
                "Operation is no longer active",
            )
    }

    private fun checkInput(data: ByteArray?) {
        if (data != null && data.size > MAX_RECEIVE_DATA)
            throw ServiceSpecificException(ResponseCode.TOO_MUCH_DATA, "Oversized input (${data.size}B)")
    }

    private fun consumeUsage() {
        if (usageKey == null || (keyParams.usageCountLimit <= 0 && keyParams.maxUsesPerBoot <= 0)) return
        SecurityLevelInterceptor.consumeUsage(usageKey, keyParams)
    }

    companion object {
        fun create(
            info: SecurityLevelInterceptor.Info,
            op: OpRequest,
            usageKey: SecurityLevelInterceptor.Key?,
        ): SoftwareOperationBinder {
            val p = info.params
            val purpose =
                op.purpose.takeIf { it >= 0 }
                    ?: p.purpose.firstOrNull()
                    ?: throw ServiceSpecificException(
                        KeymasterDefs.KM_ERROR_INVALID_ARGUMENT,
                        "No key purpose specified",
                    )
            val effective = effectiveOperationParameters(p, op, purpose)
            effective.digestError?.let { throw ServiceSpecificException(it, "Unsupported operation digest") }
            effective.mgfDigestError?.let { throw ServiceSpecificException(it, "Unsupported MGF digest") }
            val digest = effective.digest
            val padding = effective.padding
            val blockMode = op.blockMode.takeIf { it != 0 } ?: p.blockMode.firstOrNull()
            val rsaKeyBytes = (info.keyPair?.public as? java.security.interfaces.RSAPublicKey)?.let { (it.modulus.bitLength() + 7) / 8 }
            val engine: OpEngine =
                try {
                    when (p.algorithm) {
                    Algorithm.HMAC -> {
                        if (purpose != KeymasterDefs.KM_PURPOSE_SIGN && purpose != KeymasterDefs.KM_PURPOSE_VERIFY)
                            throw ServiceSpecificException(
                                KeymasterDefs.KM_ERROR_UNSUPPORTED_PURPOSE,
                                "Unsupported purpose for HMAC: $purpose",
                            )
                        if (digest == KeymasterDefs.KM_DIGEST_NONE)
                            throw ServiceSpecificException(KeymasterDefs.KM_ERROR_UNSUPPORTED_DIGEST, "HMAC requires a digest")
                        MacEngine(
                            Mac.getInstance("Hmac${operationDigestName(digest)}").apply {
                                init(
                                    info.secretKey
                                        ?: throw ServiceSpecificException(
                                            KeymasterDefs.KM_ERROR_INVALID_ARGUMENT,
                                            "HMAC operation has no secret key",
                                        )
                                )
                            },
                            purpose == KeymasterDefs.KM_PURPOSE_VERIFY,
                        )
                    }
                    Algorithm.EC,
                    Algorithm.RSA ->
                        when (purpose) {
                            KeyPurpose.SIGN ->
                                if (
                                    p.algorithm == Algorithm.RSA && rsaKeyBytes != null &&
                                        digest == KeymasterDefs.KM_DIGEST_NONE && padding == KeymasterDefs.KM_PAD_NONE
                                )
                                    RawRsaSignEngine(
                                        Cipher.getInstance("RSA/ECB/NoPadding").apply {
                                            init(Cipher.ENCRYPT_MODE, info.keyPair!!.private)
                                        },
                                        rsaKeyBytes,
                                    ).apply { modulus = (info.keyPair!!.public as java.security.interfaces.RSAPublicKey).modulus }
                                else SignatureEngine(
                                    Signature.getInstance(signatureAlgorithm(p.algorithm, digest, padding)).apply {
                                        initSign(info.keyPair!!.private)
                                    },
                                    false,
                                    // undigested RSA signing; PKCS#1 v1.5 padding needs 11 bytes of the block
                                    rsaKeyBytes?.takeIf { digest == KeymasterDefs.KM_DIGEST_NONE }?.let {
                                        RsaInputLimit(it, if (padding == KeymasterDefs.KM_PAD_RSA_PKCS1_1_5_SIGN) it - 11 else it)
                                    },
                                ).apply {
                                    keepBytes = (info.keyPair?.public as? java.security.interfaces.ECPublicKey)
                                        ?.takeIf { digest == KeymasterDefs.KM_DIGEST_NONE }
                                        ?.let { (it.params.curve.field.fieldSize + 7) / 8 }
                                }
                            KeyPurpose.VERIFY ->
                                SignatureEngine(
                                    Signature.getInstance(signatureAlgorithm(p.algorithm, digest, padding)).apply {
                                        initVerify(info.keyPair!!.public)
                                    },
                                    true,
                                )
                            KeyPurpose.AGREE_KEY ->
                                KeyAgreementEngine(
                                    KeyAgreement.getInstance("ECDH").apply { init(info.keyPair!!.private) }
                                )
                            KeyPurpose.ENCRYPT,
                            KeyPurpose.DECRYPT ->
                                CipherEngine(
                                    buildCipher(p, op, digest, effective.mgfDigest, padding, blockMode, info, purpose),
                                    rsaKeyBytes?.let { RsaInputLimit(it, it) },
                                ).apply {
                                    if (purpose == KeyPurpose.DECRYPT && padding == KeymasterDefs.KM_PAD_NONE)
                                        modulus = (info.keyPair?.public as? java.security.interfaces.RSAPublicKey)?.modulus
                                }
                            else ->
                                throw ServiceSpecificException(
                                    KeymasterDefs.KM_ERROR_UNSUPPORTED_PURPOSE,
                                    "Unsupported purpose: $purpose",
                                )
                        }
                    Algorithm.AES ->
                        when (purpose) {
                            KeyPurpose.ENCRYPT,
                            KeyPurpose.DECRYPT ->
                                CipherEngine(buildCipher(p, op, digest, effective.mgfDigest, padding, blockMode, info, purpose))
                            else ->
                                throw ServiceSpecificException(
                                    KeymasterDefs.KM_ERROR_UNSUPPORTED_PURPOSE,
                                    "Unsupported purpose: $purpose",
                                )
                        }
                    else ->
                        throw ServiceSpecificException(
                            KeymasterDefs.KM_ERROR_UNSUPPORTED_PURPOSE,
                            "Unsupported algorithm: ${p.algorithm}",
                        )
                    }
                } catch (e: ServiceSpecificException) {
                    throw e
                } catch (e: Throwable) {
                    throw ServiceSpecificException(
                        KeymasterDefs.KM_ERROR_UNSUPPORTED_ALGORITHM,
                        e.message ?: "Software operation setup failed",
                    )
                }
            return SoftwareOperationBinder(engine, usageKey, p)
        }

        private fun operationDigestName(digest: Int): String =
            digestNameOrNull(digest)
                ?: throw ServiceSpecificException(KeymasterDefs.KM_ERROR_UNSUPPORTED_DIGEST, "Unsupported digest: $digest")

        private fun signatureAlgorithm(algorithm: Int, digest: Int, padding: Int?): String {
            val keyAlgo =
                when (algorithm) {
                    Algorithm.EC -> "ECDSA"
                    Algorithm.RSA -> "RSA"
                    else ->
                        throw ServiceSpecificException(
                            KeymasterDefs.KM_ERROR_UNSUPPORTED_PURPOSE,
                            "Unsupported signature algorithm",
                        )
                }
            val name = "${operationDigestName(digest)}with$keyAlgo"
            return if (algorithm == Algorithm.RSA && padding == KeymasterDefs.KM_PAD_RSA_PSS)
                "${operationDigestName(digest)}withRSA/PSS"
            else name
        }

        private fun buildCipher(
            p: KeyGenParameters,
            op: OpRequest,
            digest: Int,
            mgfDigest: Int,
            padding: Int?,
            blockMode: Int?,
            info: SecurityLevelInterceptor.Info,
            purpose: Int,
        ): Cipher {
            val keyAlgo =
                when (p.algorithm) {
                    Algorithm.RSA -> "RSA"
                    Algorithm.AES -> "AES"
                    else ->
                        throw ServiceSpecificException(
                            KeymasterDefs.KM_ERROR_UNSUPPORTED_PURPOSE,
                            "Unsupported cipher algorithm",
                        )
                }
            val mode =
                when (blockMode) {
                    KeymasterDefs.KM_MODE_ECB -> "ECB"
                    KeymasterDefs.KM_MODE_CBC -> "CBC"
                    KeymasterDefs.KM_MODE_CTR -> "CTR"
                    KeymasterDefs.KM_MODE_GCM -> "GCM"
                    else -> "ECB"
                }
            val pad =
                when (padding) {
                    KeymasterDefs.KM_PAD_NONE -> "NoPadding"
                    KeymasterDefs.KM_PAD_RSA_OAEP -> "OAEPPadding"
                    KeymasterDefs.KM_PAD_RSA_PKCS1_1_5_ENCRYPT,
                    KeymasterDefs.KM_PAD_RSA_PKCS1_1_5_SIGN -> "PKCS1Padding"
                    KeymasterDefs.KM_PAD_PKCS7 -> "PKCS7Padding"
                    else -> "NoPadding"
                }
            val opMode = if (purpose == KeyPurpose.ENCRYPT) Cipher.ENCRYPT_MODE else Cipher.DECRYPT_MODE
            return Cipher.getInstance("$keyAlgo/$mode/$pad").apply {
                val spec: java.security.spec.AlgorithmParameterSpec? =
                    when {
                        blockMode == KeymasterDefs.KM_MODE_GCM ->
                            GCMParameterSpec(
                                op.macLength ?: 128,
                                // no caller nonce: encrypt under a fresh random nonce (returned as NONCE), never a fixed one
                                op.nonce ?: ByteArray(12).also {
                                    if (opMode == Cipher.ENCRYPT_MODE) java.security.SecureRandom().nextBytes(it)
                                },
                            )
                        padding == KeymasterDefs.KM_PAD_RSA_OAEP ->
                            OAEPParameterSpec(
                                operationDigestName(digest).replace("SHA", "SHA-"),
                                "MGF1",
                                mgf1ParameterSpecOrNull(mgfDigest)
                                    ?: throw ServiceSpecificException(
                                        KeymasterDefs.KM_ERROR_UNSUPPORTED_MGF_DIGEST,
                                        "Unsupported MGF digest: $mgfDigest",
                                    ),
                                PSource.PSpecified.DEFAULT,
                            )
                        op.nonce != null -> IvParameterSpec(op.nonce)
                        else -> null
                    }
                val key: Key =
                    when {
                        info.secretKey != null -> info.secretKey
                        opMode == Cipher.ENCRYPT_MODE -> info.keyPair!!.public
                        else -> info.keyPair!!.private
                    }
                if (spec != null) init(opMode, key, spec) else init(opMode, key)
            }
        }
    }
}
