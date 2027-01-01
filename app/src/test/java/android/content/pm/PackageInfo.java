/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.content.pm;

/** Test-only stand-in for android.jar's PackageInfo, whose constructor and methods throw in unit tests. */
public class PackageInfo {
    public String packageName;
    public SigningInfo signingInfo;

    public long getLongVersionCode() {
        return 1;
    }
}
