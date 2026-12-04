/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS

import android.hardware.security.keymint.KeyParameter
import android.hardware.security.keymint.KeyParameterValue
import io.github.beakthoven.TrickyStoreOSS.CertificateGen.KeyGenParameters
import javax.security.auth.x500.X500Principal
import org.junit.Assert.assertArrayEquals
import org.junit.Test

/**
 * Tag::CERTIFICATE_SUBJECT holds a DER-encoded X.500 name; KeyMint uses it as the certificate subject as
 * given. The forged certificate must carry the same name, RDNs in the requested order.
 */
class CertificateSubjectTest {
    companion object {
        private const val TAG_CERTIFICATE_SUBJECT = -1879047185 // keymint Tag.CERTIFICATE_SUBJECT
    }

    @Test
    fun multiPartSubjectKeepsItsOrder() {
        val requested = X500Principal("CN=Example Key, O=Example Org, C=US").encoded
        val params = KeyGenParameters(
            arrayOf(KeyParameter().apply {
                tag = TAG_CERTIFICATE_SUBJECT
                value = KeyParameterValue.blob(requested)
            })
        )
        assertArrayEquals("subject DER", requested, params.certificateSubject!!.encoded)
    }
}
