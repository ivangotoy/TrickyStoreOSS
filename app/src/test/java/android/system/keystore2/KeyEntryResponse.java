/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.os.Parcel;
import android.os.Parcelable;

/**
 * Test-only stand-in for the hidden parcelable: SecurityLevelInterceptor.Info and the getKeyEntry cache hold
 * one. The parcel layout is this stand-in's own: the metadata only (the security-level binder is not carried).
 */
public class KeyEntryResponse implements Parcelable {
    public IKeystoreSecurityLevel iSecurityLevel;
    public KeyMetadata metadata;

    public static final Creator<KeyEntryResponse> CREATOR = new Creator<KeyEntryResponse>() {
        @Override
        public KeyEntryResponse createFromParcel(Parcel in) {
            KeyEntryResponse r = new KeyEntryResponse();
            r.metadata = in.readTypedObject(KeyMetadata.CREATOR);
            return r;
        }

        @Override
        public KeyEntryResponse[] newArray(int size) {
            return new KeyEntryResponse[size];
        }
    };

    @Override
    public int describeContents() {
        return 0;
    }

    @Override
    public void writeToParcel(Parcel out, int flags) {
        out.writeTypedObject(metadata, flags);
    }
}
