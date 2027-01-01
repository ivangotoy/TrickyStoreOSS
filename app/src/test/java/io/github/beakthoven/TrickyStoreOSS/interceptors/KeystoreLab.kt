/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.content.pm.IPackageManager
import android.content.pm.PackageInfo
import android.content.pm.SigningInfo
import android.hardware.security.keymint.KeyParameter
import android.hardware.security.keymint.KeyParameterValue
import android.os.Build
import android.os.IBinder
import android.os.Parcel
import android.os.ServiceSpecificException
import android.os.SystemProperties
import android.system.keystore2.CreateOperationResponse
import android.system.keystore2.IKeystoreOperation
import android.system.keystore2.IKeystoreSecurityLevel
import android.system.keystore2.IKeystoreService
import android.system.keystore2.KeyDescriptor
import android.system.keystore2.KeyEntryResponse
import android.system.keystore2.KeyMetadata
import io.github.beakthoven.TrickyStoreOSS.AttestUtils
import io.github.beakthoven.TrickyStoreOSS.CertificateGen
import io.github.beakthoven.TrickyStoreOSS.KeyBoxUtils
import io.github.beakthoven.TrickyStoreOSS.PersistenceManager
import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig
import java.io.ByteArrayInputStream
import java.io.File
import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.Security
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.atomic.AtomicReference
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.rules.ExternalResource

// IKeystoreSecurityLevel and IKeystoreService transaction codes (stand-ins)
internal const val CREATE_OPERATION = 1
internal const val GENERATE_KEY = 2
internal const val IMPORT_KEY = 3
internal const val GET_KEY_ENTRY = 2
internal const val UPDATE_SUBCOMPONENT = 3
internal const val DELETE_KEY = 5
internal const val GRANT = 6
internal const val UNGRANT = 7

// android.system.keystore2 Domain, KeyPermission and ResponseCode (the stub module is compile-only)
internal const val DOMAIN_APP = 0
internal const val DOMAIN_GRANT = 1
internal const val DOMAIN_KEY_ID = 4
internal const val MAY_DELETE = 1
internal const val MAY_GET_INFO = 4
internal const val MAY_UPDATE = 128
internal const val MAY_USE = 256
internal const val PERMISSION_DENIED = 6
internal const val KEY_NOT_FOUND = 7
internal const val BACKEND_BUSY = 18

// android.security.keymaster.KeymasterDefs
internal const val KM_ERROR_UNSUPPORTED_KEY_SIZE = -6
internal const val KM_ERROR_INVALID_ARGUMENT = -38

// android.hardware.security.keymint: Algorithm, KeyPurpose, Digest, PaddingMode, EcCurve
internal const val RSA = 1
internal const val EC = 3
internal const val AES = 32
internal const val HMAC = 128
internal const val DECRYPT = 1
internal const val SIGN = 2
internal const val ATTEST_KEY = 7
internal const val SHA_2_256 = 4
internal const val PKCS1_ENCRYPT = 4
internal const val PKCS1_SIGN = 5
internal const val P_256 = 1

// android.hardware.security.keymint.Tag
private const val TAG_PURPOSE = 536870913
private const val TAG_ALGORITHM = 268435458
private const val TAG_KEY_SIZE = 805306371
private const val TAG_DIGEST = 536870917
private const val TAG_PADDING = 536870918
private const val TAG_EC_CURVE = 268435466
private const val TAG_RSA_PUBLIC_EXPONENT = 1342177480
private const val TAG_NO_AUTH_REQUIRED = 1879048695
private const val TAG_ATTESTATION_CHALLENGE = -1879047484
private const val TAG_ATTESTATION_ID_SERIAL = -1879047479
private const val TAG_NONCE = -1879047191

private val MESSAGE = "message".toByteArray()

/** What the app gets for one call: the reply of the module, or keystore2's when the module lets the call through. */
internal class Answer(val fromModule: Boolean, private val reply: Parcel) {
    /** The service-specific error of the reply, null for a success. */
    val error: Int? =
        try {
            reply.setDataPosition(0)
            reply.readException()
            null
        } catch (e: ServiceSpecificException) {
            e.errorCode
        }

    private fun body(): Parcel = reply.apply {
        setDataPosition(0)
        readException()
    }

    fun metadata(): KeyMetadata = body().readTypedObject(KeyMetadata.CREATOR)!!

    fun keyEntry(): KeyMetadata = body().readTypedObject(KeyEntryResponse.CREATOR)!!.metadata

    fun descriptor(): KeyDescriptor = body().readTypedObject(KeyDescriptor.CREATOR)!!

    fun operation(): IKeystoreOperation = body().readTypedObject(CreateOperationResponse.CREATOR)!!.iOperation

    override fun toString() = (if (fromModule) "module" else "keystore2") + (error?.let { " error $it" } ?: " success")
}

internal fun leafOf(metadata: KeyMetadata): X509Certificate =
    CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(metadata.certificate)) as X509Certificate

/** Ends the operation; true when what it returns is a SHA-256 signature of the message made with [key]. */
internal fun IKeystoreOperation.signsWith(key: PublicKey): Boolean {
    val signature = finish(MESSAGE, null)
    return Signature.getInstance(if (key.algorithm == "RSA") "SHA256withRSA" else "SHA256withECDSA").run {
        initVerify(key)
        update(MESSAGE)
        verify(signature)
    }
}

internal fun param(tag: Int, value: KeyParameterValue) = KeyParameter().apply {
    this.tag = tag
    this.value = value
}

internal fun byAlias(alias: String) = KeyDescriptor().apply {
    domain = DOMAIN_APP
    nspace = -1
    this.alias = alias
}

internal fun byId(domain: Int, id: Long) = KeyDescriptor().apply {
    this.domain = domain
    nspace = id
}

internal fun keyParams(
    algorithm: Int,
    size: Int?,
    vararg more: KeyParameter,
    purpose: Int = SIGN,
    challenge: Boolean = true,
): Array<KeyParameter> = listOfNotNull(
    param(TAG_ALGORITHM, KeyParameterValue.algorithm(algorithm)),
    size?.let { param(TAG_KEY_SIZE, KeyParameterValue.integer(it)) },
    param(TAG_PURPOSE, KeyParameterValue.keyPurpose(purpose)),
    param(TAG_DIGEST, KeyParameterValue.digest(SHA_2_256)),
    param(TAG_NO_AUTH_REQUIRED, KeyParameterValue.boolValue(true)),
    if (challenge) attestationChallenge(16) else null,
    *more,
).toTypedArray()

internal fun rsa(
    size: Int?,
    exponent: Long?,
    vararg more: KeyParameter,
    purpose: Int = SIGN,
    challenge: Boolean = true,
    padding: Int = PKCS1_SIGN,
): Array<KeyParameter> = keyParams(
    RSA,
    size,
    *listOfNotNull(
        exponent?.let { param(TAG_RSA_PUBLIC_EXPONENT, KeyParameterValue.longInteger(it)) },
        param(TAG_PADDING, KeyParameterValue.paddingMode(padding)),
        *more,
    ).toTypedArray(),
    purpose = purpose,
    challenge = challenge,
)

internal fun ec(size: Int? = 256, curve: Int? = P_256, purpose: Int = SIGN, challenge: Boolean = true) = keyParams(
    EC,
    size,
    *listOfNotNull(curve?.let { param(TAG_EC_CURVE, KeyParameterValue.ecCurve(it)) }).toTypedArray(),
    purpose = purpose,
    challenge = challenge,
)

internal fun attestationChallenge(bytes: Int) = param(TAG_ATTESTATION_CHALLENGE, KeyParameterValue.blob(ByteArray(bytes)))

internal fun serialNumber() = param(TAG_ATTESTATION_ID_SERIAL, KeyParameterValue.blob("serial".toByteArray()))

internal fun operationParams(purpose: Int = SIGN, padding: Int? = null, nonce: Boolean = false): Array<KeyParameter> =
    listOfNotNull(
        param(TAG_PURPOSE, KeyParameterValue.keyPurpose(purpose)),
        param(TAG_DIGEST, KeyParameterValue.digest(SHA_2_256)),
        padding?.let { param(TAG_PADDING, KeyParameterValue.paddingMode(it)) },
        if (nonce) param(TAG_NONCE, KeyParameterValue.blob(ByteArray(12))) else null,
    ).toTypedArray()

/** The value [body] returns, or null when it has not returned after [limitMs]; its thread does not outlive the JVM. */
internal fun <T : Any> within(limitMs: Long, body: () -> T): T? {
    val result = AtomicReference<Result<T>?>()
    Thread { result.set(runCatching(body)) }.apply { isDaemon = true }.run {
        start()
        join(limitMs)
    }
    return result.get()?.getOrThrow()
}

/** Runs [body] with 0 until [threads] at the same moment and returns what each gave. */
internal fun <T> together(threads: Int, body: (Int) -> T): List<T> {
    val start = java.util.concurrent.CountDownLatch(1)
    val results = arrayOfNulls<Result<T>>(threads)
    val all = (0 until threads).map { n ->
        Thread {
            start.await()
            results[n] = runCatching { body(n) }
        }.apply { isDaemon = true; start() }
    }
    start.countDown()
    all.forEach { it.join(30_000) }
    return results.map { (it ?: throw AssertionError("a thread did not end within 30 s")).getOrThrow() }
}

/**
 * The module between apps and keystore2: calls go through both hooks of the real interceptors as the binder
 * interceptor runs them, software keys are persisted in a temporary directory. keystore2 itself holds no key unless a
 * test gives its reply, so it answers KEY_NOT_FOUND. Each test uses apps of its own.
 */
internal class KeystoreLab : ExternalResource() {
    companion object {
        private val uids = java.util.concurrent.atomic.AtomicInteger(10200)
    }

    private val target = identityProxy<IBinder>("keystore2")
    private val packages = java.util.concurrent.ConcurrentHashMap<Int, String>()
    private val saved = ArrayList<Pair<java.lang.reflect.Field, Any?>>()
    private lateinit var savedDir: File
    private lateinit var work: File
    private lateinit var modes: HashMap<String, PkgConfig.Mode>

    lateinit var tee: SecurityLevelInterceptor
        private set
    lateinit var strongBox: SecurityLevelInterceptor
        private set

    /** Answered to PackageManager's permission question. */
    @Volatile var permissionsGranted = false

    /** False: PackageManager does not know the packages' signers. */
    @Volatile var signersKnown = true

    private fun set(owner: Class<*>, name: String, value: Any?) {
        val field = owner.getDeclaredField(name).apply { isAccessible = true }
        saved.add(field to field.get(null))
        field.set(null, value)
    }

    /** A certificate of another issuer, with its key pair. */
    fun selfSigned(name: String): Pair<java.security.KeyPair, X509Certificate> {
        val pair = KeyPairGenerator.getInstance("EC", BouncyCastleProvider.PROVIDER_NAME).apply { initialize(256) }.generateKeyPair()
        val subject = X500Name("CN=$name")
        val holder = JcaX509v3CertificateBuilder(subject, BigInteger.ONE, Date(0), Date(4_000_000_000_000L), subject, pair.public)
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(pair.private))
        return pair to JcaX509CertificateConverter().getCertificate(holder)
    }

    /** False: no keybox is loaded. */
    fun useKeybox(present: Boolean) {
        val keybox = selfSigned("Lab Keybox").let { CertificateGen.KeyBox(it.first, listOf(it.second)) }
        KeyBoxUtils::class.java.getDeclaredField("keyboxSnapshot").apply { isAccessible = true }
            .set(KeyBoxUtils, if (present) mapOf("EC" to keybox) else emptyMap<String, CertificateGen.KeyBox>())
    }

    override fun before() {
        // as Main.kt does at daemon start
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        Security.addProvider(BouncyCastleProvider())
        SystemProperties.values["ro.boot.vbmeta.digest"] = "0f".repeat(32)
        SystemProperties.values["ro.boot.vbmeta.public_key_digest"] = "0e".repeat(32)
        SystemProperties.values["init.svc.logd"] = "stopped" // the log stand-in copies all its lines for each new one
        Build.VERSION.SECURITY_PATCH = "2025-01-05"
        savedDir = PersistenceManager.dir
        work = Files.createTempDirectory("tsoss-lab").toFile()
        storage(true)
        modes = HashMap()
        permissionsGranted = false
        signersKnown = true
        val pm = object : IPackageManager {
            override fun getPackagesForUid(uid: Int): Array<String>? = packages[uid]?.let { arrayOf(it) }

            override fun checkPermission(permName: String, pkgName: String, userId: Int) = if (permissionsGranted) 0 else -1

            override fun getPackageInfo(packageName: String, flags: Int, userId: Int) = PackageInfo().apply {
                this.packageName = packageName
                if (signersKnown) signingInfo = SigningInfo(android.content.pm.Signature("signer of $packageName".toByteArray()))
            }

            override fun getPackageInfo(packageName: String, flags: Long, userId: Int) = getPackageInfo(packageName, 0, userId)
        }
        val probe = AttestUtils.ProbeResult(AttestUtils.ProbeStatus.AVAILABLE)
        set(PkgConfig::class.java, "packageModes", modes)
        set(PkgConfig::class.java, "iPm", pm)
        set(PkgConfig::class.java, "probe", probe)
        set(AttestUtils::class.java, "cachedProbeResult", probe)
        BaseKeystoreInterceptor::class.java.getDeclaredField("keystore").apply { isAccessible = true }
            .set(Keystore2Interceptor, target)
        useKeybox(true)
        newDaemon()
    }

    override fun after() {
        newDaemon()
        for ((field, value) in saved.asReversed()) field.set(null, value)
        saved.clear()
        KeyBoxUtils::class.java.getDeclaredField("keyboxSnapshot").apply { isAccessible = true }
            .set(KeyBoxUtils, emptyMap<String, CertificateGen.KeyBox>())
        SystemProperties.values.clear()
        Build.VERSION.SECURITY_PATCH = null
        PersistenceManager.dir = savedDir
        work.deleteRecursively()
    }

    private fun newDaemon() {
        // a new process knows no key and no grant; looked up by name, so that one that is no longer there is no error
        for (name in listOf("keys", "keyPairs", "skipLeafHacks", "keysByNspace", "patchedResponses", "grants", "usageRemaining", "perBootRemaining")) {
            val field = runCatching { SecurityLevelInterceptor::class.java.getDeclaredField(name) }.getOrNull() ?: continue
            (field.apply { isAccessible = true }.get(null) as? MutableMap<*, *>)?.clear()
        }
        tee = SecurityLevelInterceptor(identityProxy<IKeystoreSecurityLevel>("tee"), 1)
        strongBox = SecurityLevelInterceptor(identityProxy<IKeystoreSecurityLevel>("strongBox"), 2)
    }

    /** The daemon ends and starts again: what is left is what it wrote to disk. */
    fun restart() {
        newDaemon()
        tee.loadPersistedKeys()
        strongBox.loadPersistedKeys()
    }

    /** False: no key can be written to disk. */
    fun storage(works: Boolean) {
        PersistenceManager.dir = if (works) File(work, "keys") else File(File(work, "file").apply { writeText("") }, "keys")
    }

    /** The uid of a newly installed app, listed in target.txt with [mode] (null: not listed). */
    fun app(mode: PkgConfig.Mode? = PkgConfig.Mode.GENERATE): Int {
        val uid = uids.incrementAndGet()
        packages[uid] = "com.example.app$uid"
        if (mode != null) modes[packages[uid]!!] = mode
        return uid
    }

    private fun error(code: Int) = Parcel.obtain().apply { writeException(ServiceSpecificException(code, "keystore2")) }

    private fun call(
        interceptor: BinderInterceptor,
        interfaceName: String,
        code: Int,
        uid: Int,
        keystore2: (Parcel.() -> Unit)?,
        request: Parcel.() -> Unit,
    ): Answer {
        fun data() = Parcel.obtain().apply {
            writeInterfaceToken(interfaceName)
            request()
            setDataPosition(0)
        }
        val before = interceptor.onPreTransact(target, code, 0, uid, 1, data())
        if (before is BinderInterceptor.OverrideReply) return Answer(true, before.reply)
        val reply = if (keystore2 == null) error(KEY_NOT_FOUND) else Parcel.obtain().apply {
            writeNoException()
            keystore2()
        }
        reply.setDataPosition(0)
        if (before == BinderInterceptor.Continue) {
            val after = interceptor.onPostTransact(target, code, 0, uid, 1, data(), reply, 0)
            if (after is BinderInterceptor.OverrideReply) return Answer(true, after.reply)
        }
        return Answer(false, reply)
    }

    private fun level(code: Int, uid: Int, at: SecurityLevelInterceptor, keystore2: (Parcel.() -> Unit)? = null, request: Parcel.() -> Unit) =
        call(at, IKeystoreSecurityLevel.DESCRIPTOR, code, uid, keystore2, request)

    private fun service(code: Int, uid: Int, keystore2: (Parcel.() -> Unit)? = null, request: Parcel.() -> Unit) =
        call(Keystore2Interceptor, IKeystoreService.DESCRIPTOR, code, uid, keystore2, request)

    /** generateKey; [real]: what keystore2 answers when the request reaches it. */
    fun generate(
        uid: Int,
        alias: String,
        params: Array<KeyParameter> = ec(),
        attestKey: KeyDescriptor? = null,
        at: SecurityLevelInterceptor = tee,
        real: KeyMetadata? = null,
    ) = level(GENERATE_KEY, uid, at, real?.let { { writeTypedObject(it, 0) } }) {
        writeTypedObject(byAlias(alias), 0)
        writeTypedObject(attestKey, 0)
        writeTypedArray(params, 0)
        writeInt(0)
        writeByteArray(ByteArray(0))
    }

    /** importKey that keystore2 accepts. */
    fun import(uid: Int, alias: String, real: KeyMetadata) = level(IMPORT_KEY, uid, tee, { writeTypedObject(real, 0) }) {
        writeTypedObject(byAlias(alias), 0)
        writeTypedObject(null as KeyDescriptor?, 0)
        writeTypedArray(ec(challenge = false), 0)
        writeInt(0)
        writeByteArray(ByteArray(1))
    }

    fun createOperation(
        uid: Int,
        key: KeyDescriptor,
        params: Array<KeyParameter> = operationParams(),
        at: SecurityLevelInterceptor = tee,
    ) = level(CREATE_OPERATION, uid, at) {
        writeTypedObject(key, 0)
        writeTypedArray(params, 0)
        writeBoolean(false)
    }

    fun getKeyEntry(uid: Int, key: KeyDescriptor) = service(GET_KEY_ENTRY, uid) { writeTypedObject(key, 0) }

    fun delete(uid: Int, key: KeyDescriptor) = service(DELETE_KEY, uid) { writeTypedObject(key, 0) }

    fun updateCertificate(uid: Int, key: KeyDescriptor, certificate: X509Certificate) = service(UPDATE_SUBCOMPONENT, uid) {
        writeTypedObject(key, 0)
        writeByteArray(certificate.encoded)
        writeByteArray(null)
    }

    /** grant; [realId]: the grant id keystore2 gives when the request reaches it. */
    fun grant(uid: Int, key: KeyDescriptor, grantee: Int, access: Int = MAY_GET_INFO or MAY_USE, realId: Long? = null) =
        service(GRANT, uid, realId?.let { { writeTypedObject(byId(DOMAIN_GRANT, it), 0) } }) {
            writeTypedObject(key, 0)
            writeInt(grantee)
            writeInt(access)
        }

    fun ungrant(uid: Int, key: KeyDescriptor, grantee: Int) = service(UNGRANT, uid) {
        writeTypedObject(key, 0)
        writeInt(grantee)
    }

    /** A key the module makes; its public key as the app sees it in the returned certificate. */
    fun newKey(uid: Int, alias: String, params: Array<KeyParameter> = ec(), at: SecurityLevelInterceptor = tee): PublicKey {
        val answer = generate(uid, alias, params, at = at)
        assertTrue("no key made by the module: $answer", answer.fromModule && answer.error == null)
        return leafOf(answer.metadata()).publicKey
    }

    fun newGrant(uid: Int, key: KeyDescriptor, grantee: Int, access: Int = MAY_GET_INFO or MAY_USE): KeyDescriptor {
        val answer = grant(uid, key, grantee, access)
        assertEquals("grant: $answer", null, answer.error)
        return answer.descriptor()
    }

    /** What keystore2 returns for a key of its own. */
    fun realKey(name: String, id: Long): KeyMetadata = KeyMetadata().apply {
        certificate = selfSigned(name).second.encoded
        key = byId(DOMAIN_KEY_ID, id)
        authorizations = emptyArray()
    }

    /** [key] as [uid] names it reads and signs as the key [expected]. */
    fun assertWorks(what: String, uid: Int, key: KeyDescriptor, expected: PublicKey, params: Array<KeyParameter> = operationParams()) {
        val entry = getKeyEntry(uid, key)
        assertEquals("$what: getKeyEntry: $entry", null, entry.error)
        assertEquals("$what: getKeyEntry gives another key", expected, leafOf(entry.keyEntry()).publicKey)
        assertSigns(what, uid, key, expected, params)
    }

    /** [key] as [uid] names it signs as the key [expected]. */
    fun assertSigns(what: String, uid: Int, key: KeyDescriptor, expected: PublicKey, params: Array<KeyParameter> = operationParams()) {
        val created = createOperation(uid, key, params)
        assertEquals("$what: createOperation: $created", null, created.error)
        assertTrue("$what: signed with another key", created.operation().signsWith(expected))
    }

    /** [key] as [uid] names it leads to no key, neither to read nor to use. */
    fun assertFindsNothing(what: String, uid: Int, key: KeyDescriptor) {
        val created = createOperation(uid, key)
        val entry = getKeyEntry(uid, key)
        assertTrue(
            "$what: createOperation: $created, getKeyEntry: $entry; both must end with KEY_NOT_FOUND",
            created.error == KEY_NOT_FOUND && entry.error == KEY_NOT_FOUND,
        )
    }
}
