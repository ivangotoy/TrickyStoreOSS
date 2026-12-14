/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.hardware.security.keymint.KeyParameter;

/** Test-only stand-in for the hidden parcelable (KeyMetadata.authorizations is typed with it). */
public class Authorization {
    public KeyParameter keyParameter;
    public int securityLevel = 0;
}
