/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.content.pm.IPackageManager
import android.content.pm.PackageInfo
import android.content.pm.Signature
import android.content.pm.SigningInfo
import android.hardware.security.keymint.KeyParameter
import android.hardware.security.keymint.KeyParameterValue
import android.os.Build
import android.os.IBinder
import android.os.IInterface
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
import io.github.beakthoven.TrickyStoreOSS.config.PkgConfig
import java.io.ByteArrayInputStream
import java.io.File
import java.lang.reflect.Proxy
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PublicKey
import java.security.Security
import java.security.cert.CertificateFactory
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/** An installed app: its package name and the certificate it is signed with. */
internal data class App(val pkg: String, val signer: String)

/**
 * A package manager with the given apps by uid. [binder] is its "package" service binder: it keeps the death
 * recipients that are linked to it, and [die] tells them, as binder does when system_server is gone.
 */
internal class TestPackages(initial: Map<Int, App>) {
    val apps = ConcurrentHashMap(initial)
    private val recipients = CopyOnWriteArrayList<IBinder.DeathRecipient>()

    private interface Service : IPackageManager, IInterface

    private val service: Service = object : Service {
        override fun getPackagesForUid(uid: Int): Array<String>? = apps[uid]?.let { arrayOf(it.pkg) }

        override fun checkPermission(permName: String, pkgName: String, userId: Int) = -1

        override fun getPackageInfo(packageName: String, flags: Long, userId: Int) = PackageInfo().apply {
            this.packageName = packageName
            signingInfo = SigningInfo(Signature(apps.values.first { it.pkg == packageName }.signer.toByteArray()))
        }

        override fun asBinder(): IBinder = binder
    }

    val manager: IPackageManager get() = service

    val binder: IBinder = Proxy.newProxyInstance(IBinder::class.java.classLoader, arrayOf(IBinder::class.java)) { proxy, method, args ->
        when (method.name) {
            "equals" -> proxy === args?.get(0)
            "hashCode" -> System.identityHashCode(proxy)
            "toString" -> "package"
            "queryLocalInterface" -> service
            "linkToDeath" -> { recipients.add(args!!.first { it is IBinder.DeathRecipient } as IBinder.DeathRecipient); null }
            "unlinkToDeath" -> recipients.remove(args!![0] as IBinder.DeathRecipient)
            "isBinderAlive", "pingBinder" -> true
            else -> null
        }
    } as IBinder

    fun die() = recipients.toList().forEach { recipients.remove(it); it.binderDied() }
}

/**
 * The daemon's state for apps in generate mode (software keys), and the calls an app makes to keystore2, driven
 * through the hooks as the binder interceptor runs them. keystore2 itself holds no key here. Parcel, Binder, the
 * keystore2 types and the package manager are test stand-ins. Package "com.example.*" of any uid is a target.
 */
internal class SoftwareKeyBench(apps: Map<Int, App>) {
    val packages = TestPackages(apps)
    val target = identityProxy<IBinder>("target")
    val level = SecurityLevelInterceptor(identityProxy<IKeystoreSecurityLevel>("securityLevel"), 1)
    private val probe = AttestUtils.ProbeResult(AttestUtils.ProbeStatus.AVAILABLE)
    private val saved = mutableMapOf<String, Any?>()

    private fun pkgField(name: String) = PkgConfig::class.java.getDeclaredField(name).apply { isAccessible = true }

    private fun attestField(name: String) = AttestUtils::class.java.getDeclaredField(name).apply { isAccessible = true }

    private fun keyboxes(value: Map<String, CertificateGen.KeyBox>) =
        KeyBoxUtils::class.java.getDeclaredField("keyboxSnapshot").apply { isAccessible = true }.set(KeyBoxUtils, value)

    /** [managerFromService]: PkgConfig looks the package manager up itself, otherwise it has it already. */
    fun open(managerFromService: Boolean = false) {
        // as Main.kt does at daemon start
        Security.removeProvider(BouncyCastleProvider.PROVIDER_NAME)
        Security.addProvider(BouncyCastleProvider())
        SystemProperties.values["ro.boot.vbmeta.digest"] = "0f".repeat(32)
        SystemProperties.values["ro.boot.vbmeta.public_key_digest"] = "0e".repeat(32)
        Build.VERSION.SECURITY_PATCH = "2025-01-05"
        keyboxes(mapOf("EC" to CertificateGen.KeyBox(keyboxKey, listOf(certificate("Test Keybox", keyboxKey.public, keyboxKey, 0)))))
        BaseKeystoreInterceptor::class.java.getDeclaredField("keystore").apply { isAccessible = true }
            .set(Keystore2Interceptor, target)
        val modes = packages.apps.values.associate { it.pkg to PkgConfig.Mode.GENERATE }
        for ((name, value) in listOf("packageModes" to modes, "iPm" to packages.manager.takeIf { !managerFromService }, "probe" to probe)) {
            saved[name] = pkgField(name).get(null)
            pkgField(name).set(null, value)
        }
        saved["cachedProbeResult"] = attestField("cachedProbeResult").get(null)
        attestField("cachedProbeResult").set(null, probe)
        forget()
    }

    fun close() {
        for (name in listOf("packageModes", "iPm", "probe")) pkgField(name).set(null, saved[name])
        attestField("cachedProbeResult").set(null, saved["cachedProbeResult"])
        keyboxes(emptyMap())
        SystemProperties.values.clear()
        Build.VERSION.SECURITY_PATCH = null
        forget()
    }

    /** What a daemon that starts anew does not have: everything kept in memory. */
    fun forget() = with(SecurityLevelInterceptor) {
        listOf(keys, keyPairs, skipLeafHacks, keysByNspace, patchedResponses, grants, usageRemaining, perBootRemaining).forEach { it.clear() }
    }

    fun key(alias: String) = KeyDescriptor().apply { domain = 0; nspace = -1; this.alias = alias }

    private fun request(descriptor: String, write: Parcel.() -> Unit) = Parcel.obtain().apply {
        writeInterfaceToken(descriptor)
        write()
        setDataPosition(0)
    }

    private fun param(tag: Int, value: KeyParameterValue) = KeyParameter().apply { this.tag = tag; this.value = value }

    /** The reply of a call the daemon answers itself (null: it goes on to keystore2); throws the error in the reply. */
    private fun answer(result: BinderInterceptor.Result): Parcel? =
        (result as? BinderInterceptor.OverrideReply)?.reply?.apply { setDataPosition(0); readException() }

    /** generateKey of an attested EC signing key; throws what the app gets, answers the key's metadata. */
    fun generate(uid: Int, alias: String, usageLimit: Int = 0): KeyMetadata? {
        val params = listOfNotNull(
            param(ALGORITHM, KeyParameterValue.algorithm(3)),
            param(KEY_SIZE, KeyParameterValue.integer(256)),
            param(EC_CURVE, KeyParameterValue.ecCurve(1)),
            param(PURPOSE, KeyParameterValue.keyPurpose(2)),
            param(DIGEST, KeyParameterValue.digest(4)),
            param(NO_AUTH_REQUIRED, KeyParameterValue.boolValue(true)),
            param(ATTESTATION_CHALLENGE, KeyParameterValue.blob(ByteArray(16))),
            param(USAGE_COUNT_LIMIT, KeyParameterValue.integer(usageLimit)).takeIf { usageLimit > 0 },
        )
        val data = request(IKeystoreSecurityLevel.DESCRIPTOR) {
            writeTypedObject(key(alias), 0)
            writeTypedObject(null as KeyDescriptor?, 0)
            writeTypedArray(params.toTypedArray(), 0)
            writeInt(0)
            writeByteArray(ByteArray(0))
        }
        return answer(level.onPreTransact(target, GENERATE_KEY, 0, uid, 1, data))?.readTypedObject(KeyMetadata.CREATOR)
    }

    fun createOperation(uid: Int, descriptor: KeyDescriptor): IKeystoreOperation? {
        val data = request(IKeystoreSecurityLevel.DESCRIPTOR) {
            writeTypedObject(descriptor, 0)
            writeTypedArray(arrayOf(param(PURPOSE, KeyParameterValue.keyPurpose(2)), param(DIGEST, KeyParameterValue.digest(4))), 0)
            writeBoolean(false)
        }
        return answer(level.onPreTransact(target, CREATE_OPERATION, 0, uid, 1, data))
            ?.readTypedObject(CreateOperationResponse.CREATOR)?.iOperation
    }

    /** Whether [uid] gets a signature with its key [alias], checked against [public] when given. */
    fun signs(uid: Int, alias: String, public: PublicKey? = null, descriptor: KeyDescriptor = key(alias)): Boolean = runCatching {
        val text = "to be signed".toByteArray()
        val signature = createOperation(uid, descriptor)?.finish(text, null) ?: return false
        public == null || java.security.Signature.getInstance("SHA256withECDSA").run {
            initVerify(public)
            update(text)
            verify(signature)
        }
    }.getOrDefault(false)

    private fun service(uid: Int, code: Int, write: Parcel.() -> Unit) =
        Keystore2Interceptor.onPreTransact(target, code, 0, uid, 1, request(IKeystoreService.DESCRIPTOR, write))

    fun entry(uid: Int, alias: String): KeyMetadata? = runCatching {
        answer(service(uid, GET_KEY_ENTRY) { writeTypedObject(key(alias), 0) })?.readTypedObject(KeyEntryResponse.CREATOR)?.metadata
    }.getOrNull()

    /** listEntries over an empty keystore2. */
    fun listed(uid: Int): List<String> {
        val write: Parcel.() -> Unit = { writeInt(0); writeLong(-1) }
        if (service(uid, LIST_ENTRIES, write) != BinderInterceptor.Continue) return emptyList()
        val empty = Parcel.obtain().apply { writeNoException(); writeInt(0); setDataPosition(0) }
        val result = Keystore2Interceptor.onPostTransact(target, LIST_ENTRIES, 0, uid, 1, request(IKeystoreService.DESCRIPTOR, write), empty, 0)
        return answer(result)?.createTypedArray(KeyDescriptor.CREATOR).orEmpty().map { it.alias }
    }

    /** updateSubcomponent with a certificate for the key that is [padding] bytes bigger than an ordinary one. */
    fun updateCertificate(uid: Int, alias: String, public: PublicKey, padding: Int): ByteArray {
        val certificate = certificate("own", public, keyboxKey, padding).encoded
        answer(service(uid, UPDATE_SUBCOMPONENT) { writeTypedObject(key(alias), 0); writeByteArray(certificate); writeByteArray(null) })
        return certificate
    }

    /** deleteKey through both hooks; keystore2 has no key under the alias. */
    fun delete(uid: Int, alias: String) {
        val write: Parcel.() -> Unit = { writeTypedObject(key(alias), 0) }
        answer(service(uid, DELETE_KEY, write))
        val notFound = Parcel.obtain().apply { writeException(ServiceSpecificException(KEY_NOT_FOUND, "")); setDataPosition(0) }
        answer(Keystore2Interceptor.onPostTransact(target, DELETE_KEY, 0, uid, 1, request(IKeystoreService.DESCRIPTOR, write), notFound, 0))
    }

    fun publicKey(metadata: KeyMetadata): PublicKey =
        CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(metadata.certificate)).publicKey

    companion object {
        private const val CREATE_OPERATION = 1 // IKeystoreSecurityLevel AIDL transaction codes (stand-in)
        private const val GENERATE_KEY = 2
        private const val GET_KEY_ENTRY = 2 // IKeystoreService AIDL transaction codes (stand-in)
        private const val UPDATE_SUBCOMPONENT = 3
        private const val LIST_ENTRIES = 4
        private const val DELETE_KEY = 5
        private const val KEY_NOT_FOUND = 7
        private const val PURPOSE = 536870913 // android.hardware.security.keymint.Tag (stub is compile-only)
        private const val ALGORITHM = 268435458
        private const val KEY_SIZE = 805306371
        private const val DIGEST = 536870917
        private const val EC_CURVE = 268435466
        private const val USAGE_COUNT_LIMIT = 805306773
        private const val NO_AUTH_REQUIRED = 1879048695
        private const val ATTESTATION_CHALLENGE = -1879047484

        private val keyboxKey: KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()

        private fun certificate(cn: String, public: PublicKey, by: KeyPair, padding: Int) =
            JcaX509CertificateConverter().getCertificate(
                JcaX509v3CertificateBuilder(X500Name("CN=Test Keybox"), BigInteger.ONE, Date(0), Date(4_000_000_000_000L), X500Name("CN=$cn"), public)
                    .apply { if (padding > 0) addExtension(ASN1ObjectIdentifier("1.2.3.4"), false, DEROctetString(ByteArray(padding))) }
                    .build(JcaContentSignerBuilder("SHA256withECDSA").build(by.private))
            )
    }
}

/** What a JVM of its own printed, and how it ended (null: it had to be killed). */
internal class ChildResult(val exit: Int?, val output: String) {
    fun value(name: String): String? = output.lines().lastOrNull { it.startsWith("$name=") }?.substringAfter('=')

    override fun toString() = "exit $exit, output:\n$output"
}

/** Runs [main] in a JVM of its own with the classes of this one, for what ends or fills a JVM. */
internal fun runInOwnJvm(main: String, heapMb: Int, seconds: Long, vararg args: String): ChildResult {
    // a test worker may have only its own launcher in java.class.path: name the places the classes come from,
    // the stand-ins (Parcel) before android.jar (IInterface)
    val places = listOf(
        SoftwareKeyBench::class.java, Parcel::class.java, PkgConfig::class.java, Unit::class.java, BouncyCastleProvider::class.java,
        JcaContentSignerBuilder::class.java,
        org.bouncycastle.asn1.cmp.PKIMessage::class.java, IInterface::class.java,
    ).mapNotNull { it.protectionDomain?.codeSource?.location?.let { url -> File(url.toURI()).path } }
    val path = (places + System.getProperty("java.class.path").split(File.pathSeparator)).distinct().joinToString(File.pathSeparator)
    val process = ProcessBuilder(
        listOf(File(System.getProperty("java.home"), "bin/java").path, "-Xmx${heapMb}m", "-XX:+UseSerialGC", "-XX:TieredStopAtLevel=1", "-cp", path, main) + args
    ).redirectErrorStream(true).start()
    process.outputStream.close()
    val output = StringBuffer()
    val reader = thread(isDaemon = true) { runCatching { process.inputStream.reader().forEachLine { output.append(it).append('\n') } } }
    val ended = process.waitFor(seconds, TimeUnit.SECONDS)
    if (!ended) process.destroyForcibly()
    reader.join(5_000)
    return ChildResult(if (ended) process.exitValue() else null, output.toString())
}
