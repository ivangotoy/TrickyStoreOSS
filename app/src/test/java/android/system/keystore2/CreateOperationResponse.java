/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.os.Parcel;
import android.os.Parcelable;

/**
 * Test-only stand-in for the hidden parcelable, the reply of createOperation. The parcel carries the operation's
 * binder only, which here is the operation itself.
 */
public class CreateOperationResponse implements Parcelable {
    public IKeystoreOperation iOperation;
    public KeyParameters parameters;

    public static final Creator<CreateOperationResponse> CREATOR = new Creator<CreateOperationResponse>() {
        @Override
        public CreateOperationResponse createFromParcel(Parcel in) {
            CreateOperationResponse r = new CreateOperationResponse();
            r.iOperation = (IKeystoreOperation) in.readStrongBinder();
            return r;
        }

        @Override
        public CreateOperationResponse[] newArray(int size) {
            return new CreateOperationResponse[size];
        }
    };

    @Override
    public int describeContents() {
        return 0;
    }

    @Override
    public void writeToParcel(Parcel out, int flags) {
        out.writeStrongBinder(iOperation.asBinder());
    }
}
