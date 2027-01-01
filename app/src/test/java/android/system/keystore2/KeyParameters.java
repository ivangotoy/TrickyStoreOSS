/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.hardware.security.keymint.KeyParameter;

/** Test-only stand-in for the hidden parcelable (CreateOperationResponse.parameters is typed with it). */
public class KeyParameters {
    public KeyParameter[] keyParameter;
}
