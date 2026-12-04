/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.hardware.security.keymint;

/** Test-only stand-in for the hidden union: the blob arm only. */
public final class KeyParameterValue {
    private byte[] blob;

    public static KeyParameterValue blob(byte[] value) {
        KeyParameterValue v = new KeyParameterValue();
        v.blob = value;
        return v;
    }

    public byte[] getBlob() {
        return blob;
    }
}
