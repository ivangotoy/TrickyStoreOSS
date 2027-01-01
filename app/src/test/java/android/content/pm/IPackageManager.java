/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.content.pm;

import android.os.IBinder;

/**
 * Test-only stand-in for the hidden AIDL interface (the :stub project is compileOnly, absent from unit tests):
 * the two calls PkgConfig makes to decide a caller's target mode, and getPackageInfo for the owner of a uid, which
 * a test that needs owners implements (otherwise it throws, as the missing method did). A test sets its own
 * instance as PkgConfig's package manager, or serves it as the local interface of the binder named "package".
 */
public interface IPackageManager {
    String[] getPackagesForUid(int uid);

    int checkPermission(String permName, String pkgName, int userId);

    default PackageInfo getPackageInfo(String packageName, long flags, int userId) {
        throw new UnsupportedOperationException("getPackageInfo(" + packageName + ")");
    }

    default PackageInfo getPackageInfo(String packageName, int flags, int userId) {
        return getPackageInfo(packageName, (long) flags, userId);
    }

    abstract class Stub {
        public static IPackageManager asInterface(IBinder binder) {
            return (IPackageManager) binder.queryLocalInterface("android.content.pm.IPackageManager");
        }
    }
}
