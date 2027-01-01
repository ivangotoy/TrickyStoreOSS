/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.security.keystore;

/** Test-only stand-in for the hidden AIDL interface of Android 10 and 11: KeystoreInterceptor looks "get" up by reflection. */
public interface IKeystoreService {
    abstract class Stub {
        static final int TRANSACTION_get = 2;
    }
}
