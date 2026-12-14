/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.hardware.security.keymint;

import android.os.Parcel;
import android.os.Parcelable;

/**
 * Test-only stand-in for the hidden parcelable: tag and value, as KeyGenParameters reads them. The parcel
 * layout is this stand-in's own (tag, then the value's blob and boolean arms).
 */
public class KeyParameter implements Parcelable {
    public int tag = 0;
    public KeyParameterValue value;

    public static final Creator<KeyParameter> CREATOR = new Creator<KeyParameter>() {
        @Override
        public KeyParameter createFromParcel(Parcel in) {
            KeyParameter p = new KeyParameter();
            p.tag = in.readInt();
            byte[] blob = in.createByteArray();
            boolean bool = in.readBoolean();
            p.value = blob != null ? KeyParameterValue.blob(blob) : KeyParameterValue.boolValue(bool);
            return p;
        }

        @Override
        public KeyParameter[] newArray(int size) {
            return new KeyParameter[size];
        }
    };

    @Override
    public int describeContents() {
        return 0;
    }

    @Override
    public void writeToParcel(Parcel out, int flags) {
        out.writeInt(tag);
        out.writeByteArray(value == null ? null : value.getBlob());
        out.writeBoolean(value != null && value.getBoolValue());
    }
}
