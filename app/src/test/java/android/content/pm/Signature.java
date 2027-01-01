/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.content.pm;

/** Test-only stand-in for android.jar's Signature: the bytes it was made of. */
public class Signature {
    private final byte[] bytes;

    public Signature(byte[] bytes) {
        this.bytes = bytes.clone();
    }

    public byte[] toByteArray() {
        return bytes.clone();
    }
}
