/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.hardware.security.keymint;

import android.os.Parcel;

/**
 * Test-only stand-in for the hidden union: the arms the module builds and reads. A number read through another arm
 * than it was made with throws, as the AIDL union does; the blob and boolean getters answer null and false there.
 */
public final class KeyParameterValue {
    private String arm;
    private long number;
    private byte[] blob;

    private static KeyParameterValue of(String arm, long number, byte[] blob) {
        KeyParameterValue v = new KeyParameterValue();
        v.arm = arm;
        v.number = number;
        v.blob = blob;
        return v;
    }

    private long number(String wanted) {
        if (!wanted.equals(arm)) throw new IllegalStateException("bad access: " + wanted + " of " + arm);
        return number;
    }

    void writeToParcel(Parcel out) {
        out.writeString(arm);
        out.writeLong(number);
        out.writeByteArray(blob);
    }

    static KeyParameterValue readFromParcel(Parcel in) {
        return of(in.readString(), in.readLong(), in.createByteArray());
    }

    public static KeyParameterValue algorithm(int value) {
        return of("algorithm", value, null);
    }

    public int getAlgorithm() {
        return (int) number("algorithm");
    }

    public static KeyParameterValue blockMode(int value) {
        return of("blockMode", value, null);
    }

    public int getBlockMode() {
        return (int) number("blockMode");
    }

    public static KeyParameterValue paddingMode(int value) {
        return of("paddingMode", value, null);
    }

    public int getPaddingMode() {
        return (int) number("paddingMode");
    }

    public static KeyParameterValue digest(int value) {
        return of("digest", value, null);
    }

    public int getDigest() {
        return (int) number("digest");
    }

    public static KeyParameterValue ecCurve(int value) {
        return of("ecCurve", value, null);
    }

    public int getEcCurve() {
        return (int) number("ecCurve");
    }

    public static KeyParameterValue origin(int value) {
        return of("origin", value, null);
    }

    public int getOrigin() {
        return (int) number("origin");
    }

    public static KeyParameterValue keyPurpose(int value) {
        return of("keyPurpose", value, null);
    }

    public int getKeyPurpose() {
        return (int) number("keyPurpose");
    }

    public static KeyParameterValue hardwareAuthenticatorType(int value) {
        return of("hardwareAuthenticatorType", value, null);
    }

    public int getHardwareAuthenticatorType() {
        return (int) number("hardwareAuthenticatorType");
    }

    public static KeyParameterValue securityLevel(int value) {
        return of("securityLevel", value, null);
    }

    public int getSecurityLevel() {
        return (int) number("securityLevel");
    }

    public static KeyParameterValue integer(int value) {
        return of("integer", value, null);
    }

    public int getInteger() {
        return (int) number("integer");
    }

    public static KeyParameterValue longInteger(long value) {
        return of("longInteger", value, null);
    }

    public long getLongInteger() {
        return number("longInteger");
    }

    public static KeyParameterValue dateTime(long value) {
        return of("dateTime", value, null);
    }

    public long getDateTime() {
        return number("dateTime");
    }

    public static KeyParameterValue blob(byte[] value) {
        return of("blob", 0, value);
    }

    public byte[] getBlob() {
        return blob;
    }

    public static KeyParameterValue boolValue(boolean value) {
        return of("boolValue", value ? 1 : 0, null);
    }

    public boolean getBoolValue() {
        return "boolValue".equals(arm) && number != 0;
    }
}
