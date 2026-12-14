/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.content.pm;

/**
 * Test-only stand-in for the hidden AIDL interface (the :stub project is compileOnly, absent from unit tests):
 * the two calls PkgConfig makes to decide a caller's target mode. A test sets its own instance as PkgConfig's
 * package manager.
 */
public interface IPackageManager {
    String[] getPackagesForUid(int uid);

    int checkPermission(String permName, String pkgName, int userId);
}
