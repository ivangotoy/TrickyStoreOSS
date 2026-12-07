/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.hardware.security.keymint;

/** Test-only stand-in for the hidden union: the arms the module builds; only the blob arm is readable. */
public final class KeyParameterValue {
    private byte[] blob;

    public static KeyParameterValue blob(byte[] value) {
        KeyParameterValue v = new KeyParameterValue();
        v.blob = value;
        return v;
    }

    public static KeyParameterValue algorithm(int value) {
        return new KeyParameterValue();
    }

    public static KeyParameterValue digest(int value) {
        return new KeyParameterValue();
    }

    public static KeyParameterValue ecCurve(int value) {
        return new KeyParameterValue();
    }

    public static KeyParameterValue keyPurpose(int value) {
        return new KeyParameterValue();
    }

    public static KeyParameterValue boolValue(boolean value) {
        return new KeyParameterValue();
    }

    public static KeyParameterValue integer(int value) {
        return new KeyParameterValue();
    }

    public static KeyParameterValue dateTime(long value) {
        return new KeyParameterValue();
    }

    public byte[] getBlob() {
        return blob;
    }
}
