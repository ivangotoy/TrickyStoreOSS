/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.hardware.security.keymint.KeyParameter;
import android.os.Parcel;
import android.os.Parcelable;

/** Test-only stand-in for the hidden parcelable (KeyMetadata.authorizations is typed with it); its own parcel layout. */
public class Authorization implements Parcelable {
    public KeyParameter keyParameter;
    public int securityLevel = 0;

    public static final Creator<Authorization> CREATOR = new Creator<Authorization>() {
        @Override
        public Authorization createFromParcel(Parcel in) {
            Authorization a = new Authorization();
            a.securityLevel = in.readInt();
            a.keyParameter = in.readTypedObject(KeyParameter.CREATOR);
            return a;
        }

        @Override
        public Authorization[] newArray(int size) {
            return new Authorization[size];
        }
    };

    @Override
    public int describeContents() {
        return 0;
    }

    @Override
    public void writeToParcel(Parcel out, int flags) {
        out.writeInt(securityLevel);
        out.writeTypedObject(keyParameter, flags);
    }
}
