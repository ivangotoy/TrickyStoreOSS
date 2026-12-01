/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.os.IBinder;
import android.os.IInterface;

/**
 * Test-only stand-in for the hidden AIDL interface (the :stub project is compileOnly, so it is absent
 * from unit tests). Stub is not a Binder here: android.jar's Binder cannot be constructed in unit
 * tests, and SoftwareOperationBinder only needs the interface methods.
 */
public interface IKeystoreOperation extends IInterface {
    void updateAad(byte[] aadInput);

    byte[] update(byte[] input);

    byte[] finish(byte[] input, byte[] signature);

    void abort() throws android.os.RemoteException;

    abstract class Stub implements IKeystoreOperation {
        @Override
        public IBinder asBinder() {
            return null;
        }
    }
}
