/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.os.Parcel;
import android.os.Parcelable;

/**
 * Test-only stand-in for the hidden parcelable: the fields the attestation probe and the generateKey/getKeyEntry
 * hooks read or set. The parcel layout is this stand-in's own (key, security level, certificate, chain,
 * modification time, authorizations).
 */
public class KeyMetadata implements Parcelable {
    public Authorization[] authorizations;
    public byte[] certificate;
    public byte[] certificateChain;
    public KeyDescriptor key;
    public int keySecurityLevel = 0;
    public long modificationTimeMs = 0;

    public static final Creator<KeyMetadata> CREATOR = new Creator<KeyMetadata>() {
        @Override
        public KeyMetadata createFromParcel(Parcel in) {
            KeyDescriptor key = in.readTypedObject(KeyDescriptor.CREATOR);
            KeyMetadata m = new KeyMetadata();
            m.key = key;
            m.keySecurityLevel = in.readInt();
            m.certificate = in.createByteArray();
            m.certificateChain = in.createByteArray();
            m.modificationTimeMs = in.readLong();
            m.authorizations = in.createTypedArray(Authorization.CREATOR);
            return m;
        }

        @Override
        public KeyMetadata[] newArray(int size) {
            return new KeyMetadata[size];
        }
    };

    @Override
    public int describeContents() {
        return 0;
    }

    @Override
    public void writeToParcel(Parcel out, int flags) {
        out.writeTypedObject(key, flags);
        out.writeInt(keySecurityLevel);
        out.writeByteArray(certificate);
        out.writeByteArray(certificateChain);
        out.writeLong(modificationTimeMs);
        out.writeTypedArray(authorizations, flags);
    }
}
