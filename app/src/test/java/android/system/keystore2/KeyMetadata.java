/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

/** Test-only stand-in for the hidden parcelable: the certificate field the attestation probe reads. */
public class KeyMetadata {
    public byte[] certificate;
}
