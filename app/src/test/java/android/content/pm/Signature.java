/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.content.pm;

/** Test-only stand-in for android.jar's Signature, whose methods throw in unit tests. */
public class Signature {
    private final byte[] bytes;

    public Signature(byte[] bytes) {
        this.bytes = bytes;
    }

    public byte[] toByteArray() {
        return bytes.clone();
    }
}
