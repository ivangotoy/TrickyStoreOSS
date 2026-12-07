/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.os.IBinder;
import android.os.IInterface;

/**
 * Test-only stand-in for the hidden AIDL interface: the interceptor looks its transaction codes up by
 * reflection (AIDL order, FIRST_CALL_TRANSACTION + index); the attestation probe calls the two methods.
 */
public interface IKeystoreService extends IInterface {
    String DESCRIPTOR = "android.system.keystore2.IKeystoreService";

    IKeystoreSecurityLevel getSecurityLevel(int securityLevel);

    void deleteKey(KeyDescriptor key);

    abstract class Stub {
        static final int TRANSACTION_getSecurityLevel = 1;
        static final int TRANSACTION_getKeyEntry = 2;
        static final int TRANSACTION_updateSubcomponent = 3;
        static final int TRANSACTION_listEntries = 4;
        static final int TRANSACTION_deleteKey = 5;
        static final int TRANSACTION_grant = 6;
        static final int TRANSACTION_ungrant = 7;
        static final int TRANSACTION_getNumberOfEntries = 8;
        static final int TRANSACTION_listEntriesBatched = 9;

        public static IKeystoreService asInterface(IBinder binder) {
            return (IKeystoreService) binder.queryLocalInterface(DESCRIPTOR);
        }
    }
}
