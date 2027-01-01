/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.cert.Certificate
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/** What the records of one uid may take together, in bytes. */
internal const val RECORD_LIMIT = 8 * 1024 * 1024

/**
 * Key records of a chosen size in a directory of their own, for the persistence tests. A record gets its size from
 * the metadata, which PersistenceManager stores as it is. [freshUid] gives every test another uid, as the daemon
 * never sees its key directory change under it.
 */
internal class KeyRecords(val dir: File = File(Files.createTempDirectory("tsoss-records").toFile(), "keys")) {
    private val saved = PersistenceManager.dir

    init {
        android.util.Log.lines.clear()
        PersistenceManager.dir = dir
    }

    fun close() {
        PersistenceManager.dir = saved
        dir.parentFile!!.deleteRecursively()
        android.util.Log.lines.clear()
    }

    fun save(uid: Int, alias: String, metadata: ByteArray? = null, chain: List<Certificate> = Companion.chain): Boolean =
        PersistenceManager.saveKey(uid, alias, 1, false, 1L, 0, pair, null, chain, metadata, params())

    /** Saves a record whose file has exactly [size] bytes, when it is taken. */
    fun saveSized(uid: Int, alias: String, size: Int): Boolean = save(uid, alias, ByteArray(size - overhead(alias)))

    fun file(uid: Int, alias: String) = File(File(dir, "$uid"), "${sha256(alias)}.bin")

    /** All bytes the records of [uid] take. */
    fun used(uid: Int): Long = File(dir, "$uid").listFiles().orEmpty().filter { it.name.endsWith(".bin") }.sumOf { it.length() }

    fun aliases(uid: Int): Set<String> = PersistenceManager.loadAll().filter { it.uid == uid }.map { it.alias }.toSet()

    /** Fills [uid] with records of 1 MiB and one smaller one until exactly [free] bytes of the limit are left. */
    fun fill(uid: Int, free: Int = 0): List<String> {
        val rest = RECORD_LIMIT - free - used(uid).toInt()
        val sizes = List(rest / MIB) { MIB } + listOf(rest % MIB).filter { it > 0 }
        return sizes.mapIndexed { i, size ->
            "filler$i".also { check(saveSized(uid, it, size)) { "the filler record $i of $size bytes was not saved" } }
        }.also { check(used(uid) == (RECORD_LIMIT - free).toLong()) { "filled to ${used(uid)}" } }
    }

    /** The bytes of a record with this alias and an empty metadata field. */
    private fun overhead(alias: String): Int = writeRecord(4, 0, alias, 0) { it.size() }

    /**
     * Puts a record of format [version] into the directory without PersistenceManager, as an earlier daemon left it.
     * The metadata is a hole in the file, so a big record takes no space on the disk.
     */
    fun plant(version: Int, uid: Int, alias: String, metadataSize: Int = 0, usageLimit: Int = 0, owner: ByteArray? = null) {
        val head = writeRecord(version, uid, alias, metadataSize, usageLimit, owner, tail = false) { it.toByteArray() }
        val whole = writeRecord(version, uid, alias, 0, usageLimit, owner) { it.toByteArray() }
        val file = file(uid, alias).apply { parentFile!!.mkdirs() }
        RandomAccessFile(file, "rw").use {
            it.write(head)
            it.seek(head.size.toLong() + metadataSize)
            it.write(whole, head.size, whole.size - head.size)
        }
    }

    /** Plants a record of the current format whose file has exactly [size] bytes, owned by [owner]. */
    fun plantSized(uid: Int, alias: String, size: Int, owner: ByteArray) =
        plant(4, uid, alias, size - writeRecord(4, uid, alias, 0, owner = owner) { it.size() }, owner = owner)

    private fun <T> writeRecord(
        version: Int, uid: Int, alias: String, metadataSize: Int, usageLimit: Int = 0, owner: ByteArray? = null,
        tail: Boolean = true, result: (ByteArrayOutputStream) -> T,
    ): T {
        val bytes = ByteArrayOutputStream()
        with(DataOutputStream(bytes)) {
            fun block(b: ByteArray) { writeInt(b.size); write(b) }
            fun ints(vararg v: Int) { writeInt(v.size); v.forEach(::writeInt) }
            writeByte(version); writeInt(uid); writeUTF(alias); writeInt(1); writeBoolean(false); writeLong(1); writeInt(0)
            writeBoolean(true); block(pair.private.encoded); block(pair.public.encoded)
            writeBoolean(false)
            writeInt(chain.size); chain.forEach { block(it.encoded) }
            writeBoolean(true); writeInt(metadataSize)
            if (tail) {
                writeInt(3); writeInt(256); writeInt(1); ints(2); ints(4); ints(); ints(); ints(); writeInt(usageLimit)
                repeat(5) { writeBoolean(false) }
                writeBoolean(true); writeBoolean(true) // no authentication required
                repeat(2) { writeBoolean(false) }
                if (version >= 4) {
                    writeInt(0); writeInt(0); repeat(5) { writeBoolean(false) }
                    writeInt(CertificateGen.AuthPolicyProvenance.RAW_REQUEST.ordinal)
                    repeat(4) { writeBoolean(false) }
                    writeBoolean(owner != null); owner?.let(::write)
                }
            }
        }
        return result(bytes)
    }

    companion object {
        const val MIB = 1024 * 1024
        private val uids = AtomicInteger(20_000)

        fun freshUid(): Int = uids.incrementAndGet()

        private fun certificate(cn: String, size: Int): Pair<KeyPair, Certificate> {
            val kp = KeyPairGenerator.getInstance("EC").apply { initialize(size) }.generateKeyPair()
            val name = X500Name("CN=$cn")
            return kp to JcaX509CertificateConverter().getCertificate(
                JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date(0), Date(4_000_000_000_000L), name, kp.public)
                    .build(JcaContentSignerBuilder("SHA256withECDSA").build(kp.private))
            )
        }

        private val leaf = certificate("record", 256)
        val pair: KeyPair = leaf.first
        val chain: List<Certificate> = listOf(leaf.second, certificate("intermediate", 384).second, certificate("root", 384).second)

        fun params() = KeyGenParameters().apply {
            algorithm = 3 // keymint Algorithm.EC
            keySize = 256
            ecCurve = 1 // EcCurve.P_256
            purpose = mutableListOf(2) // KeyPurpose.SIGN
            digest = mutableListOf(4) // Digest.SHA_2_256
            noAuthRequired = true
            authPolicyProvenance = CertificateGen.AuthPolicyProvenance.RAW_REQUEST
        }

        private fun sha256(text: String) =
            MessageDigest.getInstance("SHA-256").digest(text.toByteArray()).joinToString("") { "%02x".format(it) }
    }
}
