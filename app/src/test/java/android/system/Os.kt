/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system

import java.io.File
import java.io.FileDescriptor
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermission

/**
 * Test-only stand-in for android.jar's Os (libcore, not implemented in unit tests), with the calls
 * PersistenceManager makes: chmod sets the owner bits of the mode, rename moves the file atomically,
 * and open/fsync/close of a directory do nothing. Kotlin, not Java: javac refuses a source file in a
 * package of the Android system module.
 */
object Os {
    @JvmStatic
    fun chmod(path: String, mode: Int) {
        val bits = listOf(0x100 to PosixFilePermission.OWNER_READ, 0x80 to PosixFilePermission.OWNER_WRITE, 0x40 to PosixFilePermission.OWNER_EXECUTE)
        Files.setPosixFilePermissions(File(path).toPath(), bits.filter { mode and it.first != 0 }.map { it.second }.toSet())
    }

    @JvmStatic
    fun rename(oldPath: String, newPath: String) {
        Files.move(File(oldPath).toPath(), File(newPath).toPath(), StandardCopyOption.ATOMIC_MOVE)
    }

    @JvmStatic
    fun open(path: String, flags: Int, mode: Int): FileDescriptor = FileDescriptor()

    @JvmStatic
    fun fsync(fd: FileDescriptor) {}

    @JvmStatic
    fun close(fd: FileDescriptor) {}
}
