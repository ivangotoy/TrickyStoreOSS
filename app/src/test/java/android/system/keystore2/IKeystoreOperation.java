/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.os.Binder;
import android.os.IBinder;
import android.os.IInterface;

/**
 * Test-only stand-in for the hidden AIDL interface (the :stub project is compileOnly, so it is absent
 * from unit tests): the interface methods, and a Stub that is its own binder, for the reply of createOperation.
 */
public interface IKeystoreOperation extends IInterface {
    void updateAad(byte[] aadInput);

    byte[] update(byte[] input);

    byte[] finish(byte[] input, byte[] signature);

    void abort() throws android.os.RemoteException;

    abstract class Stub extends Binder implements IKeystoreOperation {
        @Override
        public IBinder asBinder() {
            return this;
        }
    }
}
