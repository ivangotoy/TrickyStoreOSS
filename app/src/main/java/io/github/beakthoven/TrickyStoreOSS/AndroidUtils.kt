/*
 * Copyright 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import android.content.pm.IPackageManager
import android.content.pm.PackageManager
import android.hardware.security.keymint.SecurityLevel
import android.os.Build
import android.os.SystemProperties
import android.security.KeyStore2
import android.security.keystore.KeyStoreManager
import io.github.beakthoven.TrickyStoreOSS.AttestUtils.CachedAttestData
import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig
import io.github.beakthoven.TrickyStoreOSS.logging.Logger
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.LocalDate
import java.time.YearMonth
import java.util.concurrent.ConcurrentHashMap

object AndroidUtils {

    const val DO_NOT_REPORT = -1

    val bootKey: ByteArray by lazy {
        getBootKeyFromProp()?.also { Logger.d("Using boot key from ro.boot.vbmeta.public_key_digest") }
            ?: CachedAttestData?.verifiedBootKey?.takeIfNonZero()?.also {
                Logger.d("Using boot key from cached TEE attestation")
            }
            ?: persistedBootKey().also {
                Logger.d("Using persisted random boot key (no AVB key available)")
            }
    }

    private fun ByteArray.takeIfNonZero(): ByteArray? = takeIf { isNotEmpty() && any { it != 0.toByte() } }

    @OptIn(ExperimentalStdlibApi::class)
    fun getBootKeyFromProp(): ByteArray? {
        val digest = SystemProperties.get("ro.boot.vbmeta.public_key_digest", null) ?: return null
        if (digest.length != 64) return null
        return runCatching { digest.hexToByteArray() }.getOrNull()
    }

    @OptIn(ExperimentalStdlibApi::class)
    private fun persistedBootKey(): ByteArray {
        val file = File("/data/adb/tricky_store/boot_key")
        return runCatching {
                val stored = if (file.exists()) parseBootKeyHex(file.readText()) else null
                if (stored != null) {
                    stored
                } else {
                    if (file.exists()) Logger.w("boot_key is not 64 hex characters; regenerating it")
                    file.parentFile?.mkdirs()
                    val key = randomBytes()
                    file.writeBytesAtomically(key.toHex().toByteArray())
                    key
                }
            }
            .getOrElse {
                Logger.e("Failed to persist boot key, using ephemeral random", it)
                randomBytes()
            }
    }

    // the hash setupBootHash chose: an already set ro.boot.vbmeta.digest that is not a 64-hex digest cannot be replaced
    @Volatile private var chosenBootHash: ByteArray? = null

    fun setupBootHash() {
        chosenBootHash = getBootHashFromProp()?.also { Logger.d("Using boot hash from system property") }
            ?: getBootHashFromAttestation()?.also {
                Logger.d("Using boot hash from attestation")
                setBootHashProp(it)
            }
            ?: randomBytes().also {
                Logger.d("Generating random boot hash")
                setBootHashProp(it)
            }
    }

    /** Verified boot hash for the root of trust: the property when it holds a 64-hex digest, else the one setupBootHash chose. */
    val bootHash: ByteArray?
        get() = getBootHashFromProp() ?: chosenBootHash

    @OptIn(ExperimentalStdlibApi::class)
    fun getBootHashFromProp(): ByteArray? {
        val digest = SystemProperties.get("ro.boot.vbmeta.digest", null) ?: return null
        Logger.d("Read ro.boot.vbmeta.digest")

        if (digest.isBlank()) {
            Logger.d("Property is blank")
            return null
        }

        return if (digest.length == 64) runCatching { digest.hexToByteArray() }.getOrNull() else null
    }

    private fun getBootHashFromAttestation(): ByteArray? {
        return try {
            CachedAttestData?.verifiedBootHash?.takeIfNonZero()
        } catch (e: Exception) {
            Logger.e("Failed to get boot hash from attestation: ${e.message}")
            null
        }
    }

    private fun setBootHashProp(bytes: ByteArray) {
        val hex = bytes.toHex()
        try {
            Logger.d("Setting ro.boot.vbmeta.digest")
            SystemProperties.set("ro.boot.vbmeta.digest", hex)
        } catch (e: Exception) {
            Logger.e("Exception setting vbmeta digest: ${e.message}")
        }
    }

    private fun randomBytes(): ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }

    fun patchLevel(uid: Int): Int =
        getCustomPatchLevel(uid, "system", false) ?: Build.VERSION.SECURITY_PATCH.convertPatchLevel(false)

    fun patchLevelLong(uid: Int): Int =
        getCustomPatchLevel(uid, "system", true) ?: Build.VERSION.SECURITY_PATCH.convertPatchLevel(true)

    fun vendorPatchLevelLong(uid: Int): Int =
        getCustomPatchLevel(uid, "vendor", true) ?: Build.VERSION.SECURITY_PATCH.convertPatchLevel(true)

    fun bootPatchLevelLong(uid: Int): Int =
        getCustomPatchLevel(uid, "boot", true) ?: Build.VERSION.SECURITY_PATCH.convertPatchLevel(true)

    // For patching a real keymaster cert: null = device_default (keep the original real value),
    // DO_NOT_REPORT = omit, else = the value to inject. Used by the leaf-hack path so a real,
    // correctly-sourced patch level (e.g. boot from the boot image header) is preserved.
    fun patchLevelOverride(uid: Int): Int? = getCustomPatchLevel(uid, "system", false)

    fun vendorPatchLevelOverride(uid: Int): Int? = getCustomPatchLevel(uid, "vendor", true)

    fun bootPatchLevelOverride(uid: Int): Int? = getCustomPatchLevel(uid, "boot", true)

    private fun getCustomPatchLevel(uid: Int, component: String, isLong: Boolean): Int? {
        val pkg = PkgConfig.packagePatchLevelForUid(uid)
        val global = PkgConfig.globalPatchLevelConfig
        val value =
            when (component) {
                "system" -> pkg?.system ?: pkg?.all ?: global?.system ?: global?.all
                "vendor" -> pkg?.vendor ?: pkg?.all ?: global?.vendor ?: global?.all
                "boot" -> pkg?.boot ?: pkg?.all ?: global?.boot ?: global?.all
                else -> pkg?.all ?: global?.all
            }

        // Unset, or explicit "prop": mirror the system security-patch prop (TrickyStore behavior).
        if (value == null || value.equals("prop", ignoreCase = true))
            return Build.VERSION.SECURITY_PATCH.convertPatchLevel(isLong)

        when {
            value.equals("no", ignoreCase = true) -> return DO_NOT_REPORT
            // device_default: fall back to the device's real per-component value. In the forged
            // path that resolves to the system patch; in the patch path the caller keeps the
            // original keymaster value (null signals "do not touch").
            value.equals("device_default", ignoreCase = true) -> return null
        }

        return parsePatchLevelValue(resolveDateValue(value), component, isLong) ?: DO_NOT_REPORT
    }

    // ponytail: resolves per-attestation, so date templates stay current without a reload
    private fun resolveDateValue(value: String): String {
        val now = LocalDate.now()
        val y = "%04d".format(now.year)
        val m = "%02d".format(now.monthValue)
        val d = "%02d".format(now.dayOfMonth)
        return value
            .replace("YYYY", y, ignoreCase = true)
            .replace("MM", m, ignoreCase = true)
            .replace("DD", d, ignoreCase = true)
    }

    /** The month and, for a full date, the day of a resolved patch-level date; throws when [value] is no date. */
    private fun patchDate(value: String): Pair<YearMonth, LocalDate?> {
        val normalized = value.replace("-", "")
        require(value.matches(Regex("\\d{6}|\\d{8}|\\d{4}-\\d{2}|\\d{4}-\\d{2}-\\d{2}")))
        val year = normalized.substring(0, 4).toInt()
        val month = normalized.substring(4, 6).toInt()
        val yearMonth = YearMonth.of(year, month)
        val date = if (normalized.length == 8) LocalDate.of(year, month, normalized.substring(6, 8).toInt()) else null
        return yearMonth to date
    }

    private fun parsePatchLevelValue(value: String, component: String, isLong: Boolean): Int? {
        return runCatching {
            val (yearMonth, date) = patchDate(value)
            if (isLong && date != null) date.year * 10000 + date.monthValue * 100 + date.dayOfMonth
            else if (isLong) yearMonth.year * 10000 + yearMonth.monthValue * 100
            else yearMonth.year * 100 + yearMonth.monthValue
        }.onFailure { Logger.e("Invalid patch level for $component", it) }.getOrNull()
    }

    /** Whether a security_patch.txt value is a keyword or a date (placeholders resolved) the attestation can use. */
    fun isValidPatchLevelValue(value: String): Boolean =
        value.equals("prop", ignoreCase = true) ||
            value.equals("no", ignoreCase = true) ||
            value.equals("device_default", ignoreCase = true) ||
            runCatching { patchDate(resolveDateValue(value)) }.isSuccess

    private val osVersionMap =
        mapOf(
            Build.VERSION_CODES.CINNAMON_BUN to 170000,
            Build.VERSION_CODES.BAKLAVA to 160000,
            Build.VERSION_CODES.VANILLA_ICE_CREAM to 150000,
            Build.VERSION_CODES.UPSIDE_DOWN_CAKE to 140000,
            Build.VERSION_CODES.TIRAMISU to 130000,
            Build.VERSION_CODES.S_V2 to 120100,
            Build.VERSION_CODES.S to 120000,
            Build.VERSION_CODES.R to 110000,
            Build.VERSION_CODES.Q to 100000,
        )

    val osVersion: Int
        get() = CachedAttestData?.osVersion ?: osVersionMap[Build.VERSION.SDK_INT] ?: 170000

    private val attestVersionMap =
        mapOf(
            Build.VERSION_CODES.Q to 4, // Keymaster 4.1
            Build.VERSION_CODES.R to 4, // Keymaster 4.1
            Build.VERSION_CODES.S to 100, // KeyMint 1.0
            Build.VERSION_CODES.S_V2 to 100, // KeyMint 1.0
            Build.VERSION_CODES.TIRAMISU to 200, // KeyMint 2.0
            Build.VERSION_CODES.UPSIDE_DOWN_CAKE to 300, // KeyMint 3.0
            Build.VERSION_CODES.VANILLA_ICE_CREAM to 300, // KeyMint 3.0
            Build.VERSION_CODES.BAKLAVA to 400, // KeyMint 4.0
            Build.VERSION_CODES.CINNAMON_BUN to 500, // KeyMint 5.0
        )

    data class AttestationVersions(val attestation: Int, val keymaster: Int)

    private val resolvedVersions = ConcurrentHashMap<Int, AttestationVersions>()

    private fun cachedTeeVersions(securityLevel: Int): AttestationVersions? {
        if (securityLevel != SecurityLevel.TRUSTED_ENVIRONMENT) return null
        val data = CachedAttestData ?: return null
        val attestation = data.attestVersion ?: return null
        val keymaster = data.keymasterVersion ?: return null
        return AttestationVersions(attestation, keymaster)
    }

    private fun keymasterVersionForAttestation(attestationVersion: Int): Int =
        if (attestationVersion == 4) 41 else attestationVersion

    fun attestationVersions(securityLevel: Int): AttestationVersions {
        resolvedVersions[securityLevel]?.let {
            return it
        }

        val platformVersions =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                KeyMintVersionResolver.resolve(securityLevel)
            } else {
                null
            }
        val exact = platformVersions ?: cachedTeeVersions(securityLevel)
        if (exact != null) {
            resolvedVersions[securityLevel] = exact
            return exact
        }

        val attestation = attestVersionMap[Build.VERSION.SDK_INT] ?: 500
        return AttestationVersions(attestation, keymasterVersionForAttestation(attestation))
    }

    fun String.convertPatchLevel(isLong: Boolean): Int {
        val raw = runCatching {
            val parts = split("-")
            require(parts.size in 2..3 && parts.all { it.all(Char::isDigit) })
            val yearMonth = YearMonth.of(parts[0].toInt(), parts[1].toInt())
            if (isLong && parts.size == 3) {
                val date = LocalDate.of(yearMonth.year, yearMonth.monthValue, parts[2].toInt())
                date.year * 10000 + date.monthValue * 100 + date.dayOfMonth
            } else if (isLong) {
                yearMonth.year * 10000 + yearMonth.monthValue * 100
            } else {
                yearMonth.year * 100 + yearMonth.monthValue
            }
        }
        // Invalid platform values omit the tag rather than inventing a stale patch level.
        return raw.onFailure { Logger.e("Invalid patch level format; omitting patch level", it) }
            .getOrDefault(DO_NOT_REPORT)
    }

    private val keystore2: KeyStore2 by lazy { KeyStore2.getInstance() }

    fun getSupplementaryAttestationInfo(tag: Int): ByteArray? =
        runCatching { keystore2.getSupplementaryAttestationInfo(tag) }.getOrNull()

    /**
     * Returns a UID-independent fingerprint of the current package membership and signing
     * certificate history. Package membership is read from PackageManager on every call.
     */
    fun packageSigningIdentityFingerprint(
        pm: IPackageManager,
        uid: Int,
        userId: Int = uid / 100000,
    ): ByteArray? =
        runCatching {
                val packages = pm.getPackagesForUid(uid)?.sorted() ?: return null
                val digest = MessageDigest.getInstance("SHA-256")
                val payload = ByteArrayOutputStream()
                packages.forEach { packageName ->
                    val info =
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            pm.getPackageInfo(
                                packageName,
                                PackageManager.GET_SIGNING_CERTIFICATES.toLong(),
                                userId,
                            )
                        } else {
                            pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES, userId)
                        }
                    val certificates =
                        info.signingInfo?.signingCertificateHistory
                            ?.map { MessageDigest.getInstance("SHA-256").digest(it.toByteArray()).toHex() }
                            ?.sorted()
                            ?: return null
                    val packageBytes = packageName.toByteArray(StandardCharsets.UTF_8)
                    val certificateBytes = certificates.joinToString(",").toByteArray(StandardCharsets.UTF_8)
                    val bytes = ByteArrayOutputStream().apply {
                        write((packageBytes.size ushr 24) and 0xff)
                        write((packageBytes.size ushr 16) and 0xff)
                        write((packageBytes.size ushr 8) and 0xff)
                        write(packageBytes.size and 0xff)
                        write(packageBytes)
                        write((certificateBytes.size ushr 24) and 0xff)
                        write((certificateBytes.size ushr 16) and 0xff)
                        write((certificateBytes.size ushr 8) and 0xff)
                        write(certificateBytes.size and 0xff)
                        write(certificateBytes)
                    }.toByteArray()
                    payload.write((bytes.size ushr 24) and 0xff)
                    payload.write((bytes.size ushr 16) and 0xff)
                    payload.write((bytes.size ushr 8) and 0xff)
                    payload.write(bytes.size and 0xff)
                    payload.write(bytes)
                }
                digest.digest(payload.toByteArray())
            }
            .getOrNull()

    val moduleHash: ByteArray by lazy {
        getSupplementaryAttestationInfo(KeyStoreManager.MODULE_HASH)?.let {
            MessageDigest.getInstance("SHA-256").digest(it)
        } ?: CachedAttestData?.moduleHash ?: ByteArray(32).also { Logger.e("Failed to source module hash") }
    }
}

// A persisted boot key is 32 bytes as 64 hex characters (surrounding whitespace allowed); anything else is unusable.
@OptIn(ExperimentalStdlibApi::class)
fun parseBootKeyHex(text: String): ByteArray? {
    val hex = text.trim()
    if (hex.length != 64 || !hex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) return null
    return hex.hexToByteArray()
}

fun String.trimLine(): String = trim().split("\n").joinToString("\n") { it.trim() }

// Write <name>.tmp (mode 0600), fsync, rename over the target: a crash leaves the old file or the new one.
fun File.writeBytesAtomically(bytes: ByteArray) {
    val tmp = File(absoluteFile.parentFile, "$name.tmp")
    try {
        FileOutputStream(tmp).use { out ->
            java.nio.file.Files.setPosixFilePermissions(
                tmp.toPath(),
                java.nio.file.attribute.PosixFilePermissions.fromString("rw-------"),
            )
            out.write(bytes)
            out.fd.sync()
        }
        if (!tmp.renameTo(this)) throw IOException("Cannot replace $name")
    } catch (e: Throwable) {
        tmp.delete()
        throw e
    }
}

@OptIn(ExperimentalStdlibApi::class) fun ByteArray.toHex(): String = toHexString(HexFormat.Default)
