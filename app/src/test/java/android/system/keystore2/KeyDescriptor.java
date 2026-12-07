/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.os.Parcel;
import android.os.Parcelable;

/** Test-only stand-in for the hidden parcelable (the :stub project is compileOnly, absent from unit tests). */
public class KeyDescriptor implements Parcelable {
    public int domain = 0;
    public long nspace = 0;
    public String alias;
    public byte[] blob;

    public static final Creator<KeyDescriptor> CREATOR = new Creator<KeyDescriptor>() {
        @Override
        public KeyDescriptor createFromParcel(Parcel in) {
            KeyDescriptor d = new KeyDescriptor();
            in.readInt();
            d.domain = in.readInt();
            d.nspace = in.readLong();
            d.alias = in.readString();
            d.blob = in.createByteArray();
            return d;
        }

        @Override
        public KeyDescriptor[] newArray(int size) {
            return new KeyDescriptor[size];
        }
    };

    @Override
    public int describeContents() {
        return 0;
    }

    // AIDL parcelable layout: a size word (the parcelable's own byte count), then the fields
    @Override
    public void writeToParcel(Parcel out, int flags) {
        int aliasBytes = alias == null ? 4 : 4 + (((alias.length() + 1) * 2 + 3) & ~3);
        int blobBytes = blob == null ? 4 : 4 + ((blob.length + 3) & ~3);
        out.writeInt(4 + 4 + 8 + aliasBytes + blobBytes);
        out.writeInt(domain);
        out.writeLong(nspace);
        out.writeString(alias);
        out.writeByteArray(blob);
    }
}
