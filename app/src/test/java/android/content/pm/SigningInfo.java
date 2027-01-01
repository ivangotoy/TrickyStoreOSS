/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.content.pm;

/** Test-only stand-in for android.jar's SigningInfo, whose methods throw in unit tests. */
public class SigningInfo {
    private final Signature[] history;

    public SigningInfo(Signature... history) {
        this.history = history;
    }

    public Signature[] getSigningCertificateHistory() {
        return history;
    }
}
