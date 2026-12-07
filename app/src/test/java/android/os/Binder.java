/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.os;

/**
 * Test-only stand-in for android.jar's Binder, whose constructor throws in unit tests, so the binder
 * interceptors can be created and their hooks called directly. No IBinder method is implemented: tests
 * never transact on an interceptor.
 */
public abstract class Binder implements IBinder {
    public Binder() {}

    protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) throws RemoteException {
        return false;
    }
}
