/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.hardware.security.keymint.KeyParameter;

/** Test-only stand-in for the hidden parcelable (the :stub project is compileOnly, absent from unit tests). */
public class KeyParameters {
    public KeyParameter[] keyParameter;
}
