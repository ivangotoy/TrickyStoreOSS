/*
 * Copyright 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import android.security.keystore.KeyProperties
import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyBox
import io.github.beakthoven.TrickyStoreOSS.logging.Logger
import java.io.StringReader
import java.security.KeyPair
import java.security.Signature
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Collections
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.xmlpull.v1.XmlPullParser
import org.xmlpull.v1.XmlPullParserException
import org.xmlpull.v1.XmlPullParserFactory

object KeyBoxUtils {
    /** A keybox rejected by this parser for [reason], a fixed text that never quotes the document. */
    private class KeyboxFormatException(val reason: String) : XmlPullParserException(reason)

    @Volatile private var keyboxSnapshot: Map<String, KeyBox> = emptyMap()

    val keyboxes: Map<String, KeyBox>
        get() = keyboxSnapshot

    fun hasKeyboxes(): Boolean = keyboxSnapshot.isNotEmpty()

    @Synchronized
    fun readFromXml(xmlData: String?, isCurrent: (() -> Boolean)? = null): Boolean {
        if (xmlData == null) {
            if (isCurrent != null && !isCurrent()) return false
            val previous = keyboxSnapshot
            keyboxSnapshot = emptyMap()
            if (isCurrent != null && !isCurrent()) {
                keyboxSnapshot = previous
                return false
            }
            Logger.i("Cleared keybox snapshot")
            return true
        }

        val parsed = runCatching {
            val parser =
                XmlPullParserFactory.newInstance().newPullParser().apply {
                    setFeature(XmlPullParser.FEATURE_PROCESS_NAMESPACES, false)
                    setInput(StringReader(xmlData.trim()))
                }
            val candidate = LinkedHashMap<String, KeyBox>()
            var rootSeen = false
            var rootClosed = false
            var expectedKeyboxCount: Int? = null
            var keyboxBlockCount = 0
            var keyboxOpen = false
            var keyboxKeyCount = 0
            var keyboxAlgorithm: String? = null
            var privateKeyText: String? = null
            var certificateChainOpen = false
            var expectedCertificateCount: Int? = null
            var certificateChainSeen = false
            val certTexts = ArrayList<String>()
            var keyCount = 0

            var event = parser.eventType
            while (event != XmlPullParser.END_DOCUMENT) {
                when (event) {
                    XmlPullParser.START_TAG -> {
                        val name = parser.name
                        if (rootClosed) throw KeyboxFormatException("Unexpected content after keybox document")
                        if (!rootSeen) {
                            if (name != "AndroidAttestation" || parser.depth != 1) {
                                throw KeyboxFormatException("Invalid keybox document root")
                            }
                            rootSeen = true
                        } else {
                            when (parser.depth) {
                                2 -> {
                                    when (name) {
                                        "NumberOfKeyboxes" -> {
                                            if (expectedKeyboxCount != null) {
                                                throw KeyboxFormatException("Duplicate keybox count")
                                            }
                                            expectedKeyboxCount = readElementText(parser).trim().toIntOrNull()
                                                ?.takeIf { it >= 0 }
                                                ?: throw KeyboxFormatException("Invalid keybox count")
                                        }
                                        "Keybox" -> {
                                            if (keyboxOpen) throw KeyboxFormatException("Nested keybox element")
                                            keyboxOpen = true
                                            keyboxKeyCount = 0
                                            keyboxBlockCount++
                                        }
                                        else -> throw KeyboxFormatException("Invalid keybox document element")
                                    }
                                }
                                3 -> {
                                    if (name != "Key" || !keyboxOpen || keyboxAlgorithm != null) {
                                        throw KeyboxFormatException("Invalid keybox element")
                                    }
                                    keyboxAlgorithm = parser.getAttributeValue(null, "algorithm")
                                    privateKeyText = null
                                    certificateChainOpen = false
                                    certificateChainSeen = false
                                    expectedCertificateCount = null
                                    certTexts.clear()
                                }
                                4 -> {
                                    if (keyboxAlgorithm == null) throw KeyboxFormatException("Unexpected keybox entry")
                                    when (name) {
                                        "PrivateKey" -> {
                                            if (privateKeyText != null) {
                                                throw KeyboxFormatException("Duplicate private key element")
                                            }
                                            privateKeyText = readElementText(parser)
                                        }
                                        "CertificateChain" -> {
                                            if (certificateChainSeen) {
                                                throw KeyboxFormatException("Duplicate certificate chain")
                                            }
                                            certificateChainOpen = true
                                            certificateChainSeen = true
                                        }
                                        "Certificate" -> {
                                            // readElementText consumes the end tag: the END_TAG check never sees it
                                            if (certificateChainSeen) throw KeyboxFormatException("Unexpected certificate element")
                                            readElementText(parser).takeIf { it.isNotBlank() }?.let(certTexts::add)
                                        }
                                        else -> throw KeyboxFormatException("Unexpected keybox entry")
                                    }
                                }
                                5 -> {
                                    if (!certificateChainOpen || keyboxAlgorithm == null) {
                                        throw KeyboxFormatException("Unexpected certificate chain entry")
                                    }
                                    when (name) {
                                        "NumberOfCertificates" -> {
                                            if (expectedCertificateCount != null) {
                                                throw KeyboxFormatException("Duplicate certificate count")
                                            }
                                            expectedCertificateCount = readElementText(parser).trim().toIntOrNull()
                                                ?.takeIf { it >= 0 }
                                                ?: throw KeyboxFormatException("Invalid certificate count")
                                        }
                                        "Certificate" ->
                                            readElementText(parser).takeIf { it.isNotBlank() }?.let(certTexts::add)
                                        else -> throw KeyboxFormatException("Unexpected certificate chain entry")
                                    }
                                }
                                else -> throw KeyboxFormatException("Unexpected keybox element")
                            }
                        }
                    }
                    XmlPullParser.TEXT,
                    XmlPullParser.IGNORABLE_WHITESPACE,
                    XmlPullParser.CDSECT -> {
                        if (!parser.text.isNullOrBlank()) {
                            throw KeyboxFormatException("Unexpected text outside keybox entry")
                        }
                    }
                    XmlPullParser.END_TAG -> {
                        when (parser.name) {
                            "NumberOfKeyboxes" -> {
                                if (parser.depth != 2 || expectedKeyboxCount == null) {
                                    throw KeyboxFormatException("Unexpected keybox count")
                                }
                            }
                            "NumberOfCertificates" -> {
                                if (parser.depth != 5 || expectedCertificateCount == null) {
                                    throw KeyboxFormatException("Unexpected certificate count")
                                }
                            }
                            "Certificate" -> {
                                if (
                                    keyboxAlgorithm == null ||
                                        (parser.depth == 4 && certificateChainSeen) ||
                                        (parser.depth == 5 && !certificateChainOpen) ||
                                        parser.depth !in 4..5
                                ) {
                                    throw KeyboxFormatException("Unexpected certificate element")
                                }
                            }
                            "PrivateKey" -> {
                                if (parser.depth != 4 || keyboxAlgorithm == null) {
                                    throw KeyboxFormatException("Unexpected private key element")
                                }
                            }
                            "CertificateChain" -> {
                                if (
                                    parser.depth != 4 || !certificateChainOpen ||
                                        expectedCertificateCount != null && expectedCertificateCount != certTexts.size
                                ) {
                                    throw KeyboxFormatException("Incomplete certificate chain")
                                }
                                certificateChainOpen = false
                            }
                            "Key" -> {
                                if (
                                    parser.depth != 3 || keyboxAlgorithm == null || !keyboxOpen ||
                                        privateKeyText == null || certTexts.isEmpty() || certificateChainOpen
                                ) {
                                    throw KeyboxFormatException("Incomplete keybox entry")
                                }
                                val (algorithm, keybox) = storeKeybox(keyboxAlgorithm, privateKeyText, certTexts)
                                candidate[algorithm] = keybox
                                keyboxKeyCount++
                                keyCount++
                                keyboxAlgorithm = null
                                privateKeyText = null
                                certTexts.clear()
                            }
                            "Keybox" -> {
                                if (
                                    parser.depth != 2 || !keyboxOpen || keyboxAlgorithm != null || keyboxKeyCount == 0
                                ) {
                                    throw KeyboxFormatException("Incomplete keybox")
                                }
                                keyboxOpen = false
                            }
                            "AndroidAttestation" -> {
                                if (
                                    parser.depth != 1 || !rootSeen || keyboxOpen || keyboxAlgorithm != null ||
                                        expectedKeyboxCount != null && expectedKeyboxCount != keyboxBlockCount
                                ) {
                                    throw KeyboxFormatException("Incomplete keybox document")
                                }
                                rootClosed = true
                            }
                            else -> throw KeyboxFormatException("Unexpected keybox closing element")
                        }
                    }
                }
                event = parser.next()
            }
            if (
                !rootSeen || !rootClosed || parser.depth != 0 || keyboxOpen || keyboxAlgorithm != null ||
                    keyCount == 0 || expectedKeyboxCount != null && expectedKeyboxCount != keyboxBlockCount
            ) {
                throw KeyboxFormatException("Incomplete keybox document")
            }
            Collections.unmodifiableMap(LinkedHashMap(candidate))
        }

        val candidate = parsed.getOrElse {
            // only this parser's own reasons are named: other exception messages can quote keybox content
            val reason = (it as? KeyboxFormatException)?.let { e -> "XmlPullParserException: ${e.reason}" }
                ?: it::class.java.simpleName
            Logger.e("Error loading keybox XML; previous snapshot retained ($reason)")
            return false
        }
        if (isCurrent != null && !isCurrent()) return false
        val previous = keyboxSnapshot
        keyboxSnapshot = candidate
        if (isCurrent != null && !isCurrent()) {
            keyboxSnapshot = previous
            return false
        }
        Logger.i("Successfully updated ${candidate.size} keyboxes (${candidate.keys.joinToString()})")
        return true
    }

    private fun expiryFormat(date: Date): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }.format(date)

    private fun readElementText(parser: XmlPullParser): String {
        val sb = StringBuilder()
        var depth = 1
        var ev = parser.next()
        while (depth > 0) {
            when (ev) {
                XmlPullParser.START_TAG -> depth++
                XmlPullParser.END_TAG -> depth--
                XmlPullParser.TEXT,
                XmlPullParser.IGNORABLE_WHITESPACE,
                XmlPullParser.CDSECT -> parser.text?.let(sb::append)
                XmlPullParser.END_DOCUMENT ->
                    throw KeyboxFormatException("Unexpected EOF while parsing keybox element")
            }
            if (depth > 0) ev = parser.next()
        }
        return sb.toString()
    }

    private fun storeKeybox(
        attrAlgo: String?,
        privateKeyText: String?,
        certTexts: List<String>,
    ): Pair<String, KeyBox> {
        if (privateKeyText.isNullOrBlank() || certTexts.isEmpty()) {
            throw KeyboxFormatException("Keybox entry is missing key material")
        }
        val keyPair = CertificateUtils.convertPemToKeyPair(CertificateUtils.parseKeyPair(privateKeyText).getOrThrow())
        val derived = keyPair.private.algorithm
        val algorithmName =
            when (derived.uppercase()) {
                "ECDSA" -> KeyProperties.KEY_ALGORITHM_EC
                KeyProperties.KEY_ALGORITHM_EC -> KeyProperties.KEY_ALGORITHM_EC
                KeyProperties.KEY_ALGORITHM_RSA -> KeyProperties.KEY_ALGORITHM_RSA
                else -> derived
            }
        val attrNormalized =
            when (attrAlgo?.lowercase()) {
                "ecdsa" -> KeyProperties.KEY_ALGORITHM_EC
                "rsa" -> KeyProperties.KEY_ALGORITHM_RSA
                else -> attrAlgo?.uppercase()
            }
        if (attrNormalized != null && !attrNormalized.equals(algorithmName, ignoreCase = true)) {
            Logger.w("Keybox algorithm attribute disagrees with parsed key; using parsed key")
        }
        val certs = certTexts.map { CertificateUtils.parseCertificate(it).getOrThrow() }
        val now = Date()
        certs.forEachIndexed { index, cert ->
            val notAfter = (cert as? X509Certificate)?.notAfter ?: return@forEachIndexed
            if (notAfter.before(now)) {
                Logger.w("Keybox $algorithmName certificate ${index + 1} of ${certs.size} expired on ${expiryFormat(notAfter)}")
            }
        }
        // warnings only: a keybox whose key or chain does not fit together still loads, but every chain the module
        // builds from it fails the app's verification
        if (!keyMatchesCertificate(algorithmName, keyPair, certs[0])) {
            Logger.w("Keybox $algorithmName private key does not match certificate 1")
        }
        for (index in 0 until certs.size - 1) {
            if (runCatching { certs[index].verify(certs[index + 1].publicKey, BouncyCastleProvider.PROVIDER_NAME) }.isFailure) {
                Logger.w("Keybox $algorithmName certificate ${index + 1} is not signed by certificate ${index + 2}")
            }
        }
        return algorithmName to KeyBox(keyPair, Collections.unmodifiableList(certs))
    }

    /** Whether [certificate] holds the public key of [keyPair]: a signature by the private key verifies under it. */
    private fun keyMatchesCertificate(algorithm: String, keyPair: KeyPair, certificate: Certificate): Boolean {
        val signatureAlgorithm =
            when (algorithm) {
                KeyProperties.KEY_ALGORITHM_EC -> "SHA256withECDSA"
                KeyProperties.KEY_ALGORITHM_RSA -> "SHA256withRSA"
                else -> return true
            }
        val probe = "keybox key check".toByteArray()
        return runCatching {
            val signature = Signature.getInstance(signatureAlgorithm, BouncyCastleProvider.PROVIDER_NAME).run {
                initSign(keyPair.private)
                update(probe)
                sign()
            }
            Signature.getInstance(signatureAlgorithm, BouncyCastleProvider.PROVIDER_NAME).run {
                initVerify(certificate.publicKey)
                update(probe)
                verify(signature)
            }
        }.getOrDefault(false)
    }
}
