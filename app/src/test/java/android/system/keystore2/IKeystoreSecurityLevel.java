/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package android.system.keystore2;

import android.hardware.security.keymint.KeyParameter;
import android.os.IInterface;

/**
 * Test-only stand-in for the hidden AIDL interface: the security-level interceptor looks its transaction
 * codes up by reflection (AIDL order, FIRST_CALL_TRANSACTION + index); the attestation probe calls generateKey.
 */
public interface IKeystoreSecurityLevel extends IInterface {
    String DESCRIPTOR = "android.system.keystore2.IKeystoreSecurityLevel";

    KeyMetadata generateKey(KeyDescriptor key, KeyDescriptor attestationKey, KeyParameter[] params, int flags,
            byte[] entropy);

    abstract class Stub {
        static final int TRANSACTION_createOperation = 1;
        static final int TRANSACTION_generateKey = 2;
        static final int TRANSACTION_importKey = 3;
        static final int TRANSACTION_importWrappedKey = 4;
        static final int TRANSACTION_convertStorageKeyToEphemeral = 5;
        static final int TRANSACTION_deleteKey = 6;
    }
}
