/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.security;

/**
 * Test-only stand-in for the hidden framework class: AndroidUtils holds a lazy KeyStore2 and does not
 * initialize without the class. Unit tests never reach keystore2.
 */
public class KeyStore2 {
    public static KeyStore2 getInstance() {
        throw new UnsupportedOperationException("no keystore2 in unit tests");
    }

    public byte[] getSupplementaryAttestationInfo(int tag) {
        throw new UnsupportedOperationException("no keystore2 in unit tests");
    }
}
