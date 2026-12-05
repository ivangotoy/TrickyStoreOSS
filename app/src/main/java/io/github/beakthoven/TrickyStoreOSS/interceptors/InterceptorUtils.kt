/*
 * Copyright 2026 Dakkshesh <beakthoven@gmail.com>
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import android.os.IBinder
import android.os.Parcel
import android.os.Parcelable
import android.os.ServiceManager
import android.os.ServiceSpecificException
import android.security.Credentials
import android.security.KeyStore
import android.security.keystore.KeystoreResponse
import io.github.beakthoven.TrickyStoreOSS.logging.Logger
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

// ./inject has no timeout of its own (unbounded waitpid on the ptrace target). A normal run is one attach,
// about a dozen remote calls and one dlopen, far below this; the bound only catches a hung injector.
private const val INJECT_TIMEOUT_SECONDS = 60L

abstract class BaseKeystoreInterceptor : BinderInterceptor() {

    protected lateinit var keystore: IBinder
    protected var triedCount = 0
    protected var injected = false
    protected open val maxRetries: Int = 3

    protected abstract val serviceName: String
    protected abstract val injectionCommand: String
    protected abstract val processName: String

    fun tryRunKeystoreInterceptor(): Boolean {
        Logger.i("Trying to register ${this::class.simpleName} (attempt $triedCount)...")

        val service = getService() ?: return false
        val backdoor = getBinderBackdoor(service)

        return if (backdoor != null) {
            setupInterceptor(service, backdoor)
        } else {
            handleMissingBackdoor()
        }
    }

    protected open fun getService(): IBinder? = ServiceManager.getService(serviceName)

    protected open fun setupInterceptor(service: IBinder, backdoor: IBinder): Boolean {
        Logger.i("Registering for $serviceName: $service")

        if (!registerBinderInterceptor(backdoor, service, this)) {
            Logger.e("Failed to register interceptor for $serviceName; aborting setup")
            return false
        }

        keystore = service
        service.linkToDeath(createDeathRecipient(), 0)
        onInterceptorSetup(service, backdoor)

        return true
    }

    private fun handleMissingBackdoor(): Boolean {
        if (triedCount >= maxRetries) {
            Logger.e("Tried injection $maxRetries times but still no backdoor, exiting")
            exitProcess(1)
        }

        if (!injected) {
            performInjection()
            injected = true
        }

        triedCount++
        return false
    }

    protected open fun performInjection() {
        Logger.i("Attempting to inject into $processName...")

        val command = arrayOf("/system/bin/sh", "-c", injectionCommand)
        Logger.d("Injection command: ${command.joinToString(" ")}")

        val process = Runtime.getRuntime().exec(command)

        if (!process.waitFor(INJECT_TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            Logger.e("Injector did not finish within ${INJECT_TIMEOUT_SECONDS}s; killed it")
            Logger.e("Injection failed! Daemon will exit")
            exitProcess(1)
        }

        val exitCode = process.waitFor()
        if (exitCode != 0) {
            // ./inject logs to logcat; its argument errors (e.g. an empty `pidof`) and sh errors go to stderr only
            val stderr = runCatching {
                // InputStream.readNBytes is API 33+; read() exists on every supported level
                process.errorStream.use { s ->
                    val buf = ByteArray(minOf(s.available(), 4096))
                    String(buf, 0, maxOf(s.read(buf, 0, buf.size), 0)).trim()
                }
            }.getOrDefault("")
            Logger.e("Injector exited with status $exitCode" + if (stderr.isNotEmpty()) ": $stderr" else "")
            Logger.e("Injection failed! Daemon will exit")
            exitProcess(1)
        }

        Logger.i("Injection completed successfully")
    }

    protected open fun createDeathRecipient(): IBinder.DeathRecipient =
        object : IBinder.DeathRecipient {
            override fun binderDied() {
                Logger.d("$serviceName died, daemon restarting")
                exitProcess(0)
            }
        }

    protected open fun onInterceptorSetup(service: IBinder, backdoor: IBinder) {
        // Default implementation does nothing
    }
}

object InterceptorUtils {

    fun getTransactCode(clazz: Class<*>, method: String): Int =
        clazz.getDeclaredField("TRANSACTION_$method").apply { isAccessible = true }.getInt(null)

    fun createSuccessKeystoreResponse(): KeystoreResponse {
        val parcel = Parcel.obtain()
        try {
            parcel.writeInt(KeyStore.NO_ERROR)
            parcel.writeString("")
            parcel.setDataPosition(0)
            return KeystoreResponse.CREATOR.createFromParcel(parcel)
        } finally {
            parcel.recycle()
        }
    }

    fun createSuccessReply(resultCode: Int = KeyStore.NO_ERROR): BinderInterceptor.OverrideReply {
        val parcel = Parcel.obtain()
        parcel.writeNoException()
        parcel.writeInt(resultCode)
        return BinderInterceptor.OverrideReply(0, parcel)
    }

    fun createByteArrayReply(data: ByteArray, resultCode: Int = KeyStore.NO_ERROR): BinderInterceptor.OverrideReply {
        val parcel = Parcel.obtain()
        parcel.writeNoException()
        parcel.writeByteArray(data)
        return BinderInterceptor.OverrideReply(resultCode, parcel)
    }

    fun <T : Parcelable?> createTypedObjectReply(
        obj: T,
        flags: Int = 0,
        resultCode: Int = 0,
    ): BinderInterceptor.OverrideReply {
        val parcel = Parcel.obtain()
        parcel.writeNoException()
        parcel.writeTypedObject(obj, flags)
        return BinderInterceptor.OverrideReply(resultCode, parcel)
    }

    fun typedReply(metadata: Parcelable?): BinderInterceptor.OverrideReply = createTypedObjectReply(metadata)

    fun errorReply(errorCode: Int, message: String): BinderInterceptor.OverrideReply {
        val p = Parcel.obtain()
        p.writeException(ServiceSpecificException(errorCode, message))
        return BinderInterceptor.OverrideReply(0, p)
    }

    fun successReply(): BinderInterceptor.OverrideReply {
        val p = Parcel.obtain()
        p.writeNoException()
        return BinderInterceptor.OverrideReply(0, p)
    }

    /**
     * Forged aliases to merge into one listEntries / listEntriesBatched reply. AndroidKeyStoreSpi pages with
     * startPastAlias = last alias returned and stops on an empty batch, so a non-empty real batch may only gain
     * forged aliases below its last real alias (the real batch may be truncated); the rest come with the final,
     * empty real batch.
     */
    fun forgedAliasesForBatch(
        forged: Collection<String>,
        realAliases: Collection<String>,
        batched: Boolean,
        startPastAlias: String?,
    ): List<String> {
        val lastReal = realAliases.maxOrNull()
        return forged
            .filter { it !in realAliases }
            .filter { !batched || startPastAlias == null || it > startPastAlias }
            .filter { !batched || lastReal == null || it < lastReal }
            .sorted()
    }

    fun String.extractAlias(): String =
        sequenceOf(
            Credentials.USER_PRIVATE_KEY,
            Credentials.USER_SECRET_KEY,
            Credentials.USER_CERTIFICATE,
            Credentials.CA_CERTIFICATE,
        ).firstNotNullOfOrNull { prefix ->
            if (startsWith(prefix) && length > prefix.length) substring(prefix.length) else null
        } ?: this

    fun Parcel.hasException(): Boolean {
        return runCatching { readException() }.exceptionOrNull() != null
    }

    /** Error code of a reply that carries a ServiceSpecificException, read from the start of the parcel. */
    fun Parcel.serviceSpecificErrorCode(): Int? {
        setDataPosition(0)
        return (runCatching { readException() }.exceptionOrNull() as? ServiceSpecificException)?.errorCode
    }
}
