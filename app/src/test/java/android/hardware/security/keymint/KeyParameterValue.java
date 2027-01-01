/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.hardware.security.keymint;

import android.os.Parcel;

/**
 * Test-only stand-in for the hidden union: one arm is set, reading another one throws, as in the AIDL class (only
 * getBlob answers null then, for tests that look for the blob among all parameters). The parcel layout is this
 * stand-in's own.
 */
public final class KeyParameterValue {
    private static final int ALGORITHM = 1;
    private static final int BLOCK_MODE = 2;
    private static final int PADDING_MODE = 3;
    private static final int DIGEST = 4;
    private static final int EC_CURVE = 5;
    private static final int ORIGIN = 6;
    private static final int KEY_PURPOSE = 7;
    private static final int HARDWARE_AUTHENTICATOR_TYPE = 8;
    private static final int SECURITY_LEVEL = 9;
    private static final int BOOL_VALUE = 10;
    private static final int INTEGER = 11;
    private static final int LONG_INTEGER = 12;
    private static final int DATE_TIME = 13;
    private static final int BLOB = 14;

    private final int arm;
    private final long number;
    private final byte[] bytes;

    private KeyParameterValue(int arm, long number, byte[] bytes) {
        this.arm = arm;
        this.number = number;
        this.bytes = bytes;
    }

    private long number(int wanted) {
        if (arm != wanted) throw new IllegalStateException("bad access: arm " + wanted + " of a value with arm " + arm);
        return number;
    }

    public static KeyParameterValue algorithm(int value) {
        return new KeyParameterValue(ALGORITHM, value, null);
    }

    public int getAlgorithm() {
        return (int) number(ALGORITHM);
    }

    public static KeyParameterValue blockMode(int value) {
        return new KeyParameterValue(BLOCK_MODE, value, null);
    }

    public int getBlockMode() {
        return (int) number(BLOCK_MODE);
    }

    public static KeyParameterValue paddingMode(int value) {
        return new KeyParameterValue(PADDING_MODE, value, null);
    }

    public int getPaddingMode() {
        return (int) number(PADDING_MODE);
    }

    public static KeyParameterValue digest(int value) {
        return new KeyParameterValue(DIGEST, value, null);
    }

    public int getDigest() {
        return (int) number(DIGEST);
    }

    public static KeyParameterValue ecCurve(int value) {
        return new KeyParameterValue(EC_CURVE, value, null);
    }

    public int getEcCurve() {
        return (int) number(EC_CURVE);
    }

    public static KeyParameterValue origin(int value) {
        return new KeyParameterValue(ORIGIN, value, null);
    }

    public int getOrigin() {
        return (int) number(ORIGIN);
    }

    public static KeyParameterValue keyPurpose(int value) {
        return new KeyParameterValue(KEY_PURPOSE, value, null);
    }

    public int getKeyPurpose() {
        return (int) number(KEY_PURPOSE);
    }

    public static KeyParameterValue hardwareAuthenticatorType(int value) {
        return new KeyParameterValue(HARDWARE_AUTHENTICATOR_TYPE, value, null);
    }

    public int getHardwareAuthenticatorType() {
        return (int) number(HARDWARE_AUTHENTICATOR_TYPE);
    }

    public static KeyParameterValue securityLevel(int value) {
        return new KeyParameterValue(SECURITY_LEVEL, value, null);
    }

    public int getSecurityLevel() {
        return (int) number(SECURITY_LEVEL);
    }

    public static KeyParameterValue boolValue(boolean value) {
        return new KeyParameterValue(BOOL_VALUE, value ? 1 : 0, null);
    }

    public boolean getBoolValue() {
        return number(BOOL_VALUE) != 0;
    }

    public static KeyParameterValue integer(int value) {
        return new KeyParameterValue(INTEGER, value, null);
    }

    public int getInteger() {
        return (int) number(INTEGER);
    }

    public static KeyParameterValue longInteger(long value) {
        return new KeyParameterValue(LONG_INTEGER, value, null);
    }

    public long getLongInteger() {
        return number(LONG_INTEGER);
    }

    public static KeyParameterValue dateTime(long value) {
        return new KeyParameterValue(DATE_TIME, value, null);
    }

    public long getDateTime() {
        return number(DATE_TIME);
    }

    public static KeyParameterValue blob(byte[] value) {
        return new KeyParameterValue(BLOB, 0, value);
    }

    public byte[] getBlob() {
        return bytes;
    }

    void writeTo(Parcel out) {
        out.writeInt(arm);
        out.writeLong(number);
        out.writeByteArray(bytes);
    }

    static KeyParameterValue readFrom(Parcel in) {
        return new KeyParameterValue(in.readInt(), in.readLong(), in.createByteArray());
    }
}
