/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import java.util.concurrent.atomic.AtomicBoolean
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/**
 * A grant is for one key, not for the alias: keystore2 stores the id of the key with it and removes it with that key
 * (system/security/keystore2/src/database.rs, table persistent.grant). Once the owner has made a new key under the
 * alias, the old grant leads to nothing, whatever it allowed.
 */
class GrantReplacedKeyTest {
    @get:Rule internal val lab = KeystoreLab()

    private val everything = MAY_GET_INFO or MAY_USE or MAY_UPDATE or MAY_DELETE

    @Test
    fun anOldGrantDoesNotLeadToTheNewKey() {
        val owner = lab.app()
        val grantee = lab.app(null)
        val first = lab.newKey(owner, "shared")
        val grant = lab.newGrant(owner, byAlias("shared"), grantee)
        lab.assertWorks("before", grantee, grant, first)
        val second = lab.newKey(owner, "shared")
        lab.assertFindsNothing("after a new key", grantee, grant)
        lab.assertWorks("the owner", owner, byAlias("shared"), second)
        lab.newKey(owner, "shared", rsa(1024, 65537))
        lab.assertFindsNothing("after a third key, RSA", grantee, grant)
    }

    @Test
    fun aGrantMadeThroughTheKeyIdEndsToo() {
        val owner = lab.app()
        val grantee = lab.app()
        val made = lab.generate(owner, "shared").metadata()
        val grant = lab.newGrant(owner, byId(DOMAIN_KEY_ID, made.key.nspace), grantee)
        lab.assertWorks("before", grantee, grant, leafOf(made).publicKey)
        lab.newKey(owner, "shared")
        lab.assertFindsNothing("after a new key", grantee, grant)
    }

    @Test
    fun everyGranteeLosesTheNewKey() {
        val owner = lab.app()
        val grantees = List(3) { lab.app() }
        lab.newKey(owner, "shared")
        val grants = grantees.map { lab.newGrant(owner, byAlias("shared"), it) }
        lab.newKey(owner, "shared", at = lab.strongBox)
        grantees.zip(grants).forEach { (grantee, grant) -> lab.assertFindsNothing("grantee $grantee after a new StrongBox key", grantee, grant) }
    }

    @Test
    fun anOldGrantNeitherChangesNorDeletesTheNewKey() {
        val owner = lab.app()
        val grantee = lab.app()
        lab.newKey(owner, "shared")
        val grant = lab.newGrant(owner, byAlias("shared"), grantee, everything)
        val second = lab.newKey(owner, "shared")
        val update = lab.updateCertificate(grantee, grant, lab.selfSigned("the grantee's own").second)
        val delete = lab.delete(grantee, grant)
        assertEquals("updateSubcomponent and deleteKey through the old grant", listOf(KEY_NOT_FOUND, KEY_NOT_FOUND), listOf(update.error, delete.error))
        lab.assertWorks("the owner", owner, byAlias("shared"), second)
    }

    @Test
    fun anOldGrantDoesNotAttestWithTheNewKey() {
        val owner = lab.app()
        val grantee = lab.app()
        lab.newKey(owner, "attest key", ec(purpose = ATTEST_KEY))
        val grant = lab.newGrant(owner, byAlias("attest key"), grantee)
        assertEquals("before", null, lab.generate(grantee, "signed", attestKey = grant).error)
        val second = lab.newKey(owner, "attest key", ec(purpose = ATTEST_KEY))
        val answer = lab.generate(grantee, "signed", attestKey = grant)
        val signed = answer.error == null && runCatching { leafOf(answer.metadata()).verify(second) }.isSuccess
        assertFalse("the new attest key signed a key of the grantee", signed)
        assertTrue("a key was made with an attest key that is gone: $answer", answer.error != null)
    }

    /** The grantee does not stop using its grant while the owner replaces the key. */
    @Test
    fun noUseOfTheGrantAtTheMomentOfReplacementReachesTheNewKey() {
        val owner = lab.app()
        val grantee = lab.app()
        repeat(20) { round ->
            val first = lab.newKey(owner, "shared")
            val grant = lab.newGrant(owner, byAlias("shared"), grantee)
            val replaced = AtomicBoolean()
            val results = together(2) { n ->
                if (n == 0) {
                    lab.newKey(owner, "shared").also { replaced.set(true) }
                } else {
                    var foreign = 0
                    do {
                        val last = replaced.get()
                        val answer = lab.createOperation(grantee, grant)
                        if (answer.error == null && !answer.operation().signsWith(first)) foreign++
                    } while (!last)
                    foreign
                }
            }
            assertEquals("round $round: signatures not made with the key that was granted", 0, results[1])
        }
    }

    @Test
    fun aRestartBeforeTheGrantChangesNothing() {
        val owner = lab.app()
        val grantee = lab.app()
        val first = lab.newKey(owner, "shared")
        lab.restart()
        val grant = lab.newGrant(owner, byAlias("shared"), grantee)
        lab.assertWorks("before", grantee, grant, first)
        lab.newKey(owner, "shared")
        lab.assertFindsNothing("after a new key", grantee, grant)
        lab.restart()
        lab.assertFindsNothing("after another restart", grantee, grant)
    }

    /** The owner granted a key of keystore2 itself, then the module makes a key under the alias. */
    @Test
    fun aGrantForARealKeyDoesNotLeadToTheModulesKey() {
        val owner = lab.app()
        val grantee = lab.app()
        assertEquals("keystore2 makes the first key", null, lab.generate(owner, "shared", ec(challenge = false), real = lab.realKey("real", 4711)).error)
        val granted = lab.grant(owner, byAlias("shared"), grantee, realId = 815)
        assertEquals("keystore2's grant reaches the owner", 815L, granted.descriptor().nspace)
        val second = lab.newKey(owner, "shared")
        val answer = lab.createOperation(grantee, granted.descriptor())
        assertFalse("the grantee signs with the module's key through keystore2's grant",
            answer.error == null && answer.operation().signsWith(second))
        // in this lab keystore2 has no such grant; on a phone it answers for the key the grant was given for
        lab.assertFindsNothing("keystore2's grant", grantee, granted.descriptor())
    }
}
