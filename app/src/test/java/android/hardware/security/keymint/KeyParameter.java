/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.hardware.security.keymint;

/** Test-only stand-in for the hidden parcelable: tag and value, as KeyGenParameters reads them. */
public class KeyParameter {
    public int tag = 0;
    public KeyParameterValue value;
}
