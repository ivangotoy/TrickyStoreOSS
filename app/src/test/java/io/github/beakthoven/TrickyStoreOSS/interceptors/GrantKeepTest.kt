/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

/** A grant works as long as the key it was given for is there, and ends with an ungrant or with that key. */
class GrantKeepTest {
    @get:Rule internal val lab = KeystoreLab()

    @Test
    fun aGrantWorksAgainAndAgain() {
        val owner = lab.app()
        val grantee = lab.app(null)
        val key = lab.newKey(owner, "shared")
        val grant = lab.newGrant(owner, byAlias("shared"), grantee)
        repeat(3) { lab.assertWorks("use $it", grantee, grant, key) }
        lab.assertFindsNothing("another uid", lab.app(), grant)
        lab.assertFindsNothing("the owner, by the grant", owner, grant)
    }

    @Test
    fun aGrantOutlivesACertificateUpdate() {
        val owner = lab.app()
        val grantee = lab.app()
        val made = lab.generate(owner, "shared").metadata()
        val key = leafOf(made).publicKey
        val grant = lab.newGrant(owner, byAlias("shared"), grantee)
        for ((name, by) in listOf("alias" to byAlias("shared"), "key id" to byId(DOMAIN_KEY_ID, made.key.nspace))) {
            val certificate = lab.selfSigned("updated by $name").second
            assertEquals("updateSubcomponent by $name", null, lab.updateCertificate(owner, by, certificate).error)
            assertEquals("certificate the grantee reads, updated by $name", certificate, leafOf(lab.getKeyEntry(grantee, grant).keyEntry()))
            lab.assertSigns("after an update by $name", grantee, grant, key)
        }
        val later = lab.app()
        lab.assertSigns("a grant made after the update", later, lab.newGrant(owner, byAlias("shared"), later), key)
    }

    @Test
    fun grantsOfOtherKeysAndOwnersStay() {
        val owner = lab.app()
        val neighbour = lab.app()
        val grantee = lab.app()
        lab.newKey(owner, "shared")
        lab.newGrant(owner, byAlias("shared"), grantee)
        val otherKey = lab.newKey(owner, "other")
        val otherGrant = lab.newGrant(owner, byAlias("other"), grantee)
        val neighbourKey = lab.newKey(neighbour, "shared")
        val neighbourGrant = lab.newGrant(neighbour, byAlias("shared"), grantee)
        lab.newKey(owner, "shared")
        lab.assertWorks("another key of the owner", grantee, otherGrant, otherKey)
        lab.assertWorks("the same alias of another app", grantee, neighbourGrant, neighbourKey)
        assertEquals("deleteKey", null, lab.delete(owner, byAlias("shared")).error)
        lab.assertWorks("another key of the owner after a delete", grantee, otherGrant, otherKey)
        lab.assertWorks("the same alias of another app after a delete", grantee, neighbourGrant, neighbourKey)
    }

    /** generateKey that gives no new key, for each thing it needs: the old key and its grants are as before. */
    @Test
    fun aFailedGenerateKeyLeavesTheKeyAndItsGrants() {
        val owner = lab.app()
        val grantee = lab.app()
        val key = lab.newKey(owner, "shared")
        val grant = lab.newGrant(owner, byAlias("shared"), grantee)
        lab.newKey(owner, "signing key")
        fun fails(what: String, generate: () -> Answer) {
            val answer = generate()
            assertTrue("$what: $answer", answer.fromModule && answer.error != null)
        }
        fun stays(what: String) {
            lab.assertWorks("$what: the owner", owner, byAlias("shared"), key)
            lab.assertWorks("$what: the grantee", grantee, grant, key)
        }
        lab.useKeybox(false)
        fails("no keybox") { lab.generate(owner, "shared") }
        lab.useKeybox(true)
        stays("no keybox")
        lab.storage(false)
        fails("the key cannot be saved") { lab.generate(owner, "shared") }
        lab.storage(true)
        stays("the key cannot be saved")
        lab.signersKnown = false
        fails("the owner cannot be identified") { lab.generate(owner, "shared") }
        lab.signersKnown = true
        stays("the owner cannot be identified")
        fails("the attest key is none") { lab.generate(owner, "shared", attestKey = byAlias("signing key")) }
        stays("the attest key is none")
        fails("challenge too long") {
            lab.generate(owner, "shared", ec(challenge = false) + attestationChallenge(129))
        }
        stays("challenge too long")
        val forwarded = lab.generate(owner, "shared", ec(challenge = false)) // keystore2 answers with an error
        assertTrue("keystore2 refuses: $forwarded", !forwarded.fromModule && forwarded.error != null)
        stays("keystore2 refuses")
        lab.restart()
        lab.assertWorks("after a restart: the owner", owner, byAlias("shared"), key)
    }

    @Test
    fun aNewGrantForTheNewKeyWorks() {
        val owner = lab.app()
        val grantee = lab.app()
        val later = lab.app()
        lab.newKey(owner, "shared")
        lab.newGrant(owner, byAlias("shared"), grantee)
        repeat(2) { round ->
            val key = lab.newKey(owner, "shared")
            lab.assertWorks("round $round: the same grantee", grantee, lab.newGrant(owner, byAlias("shared"), grantee), key)
            lab.assertWorks("round $round: a new grantee", later, lab.newGrant(owner, byAlias("shared"), later), key)
        }
    }

    @Test
    fun aGrantEndsWithUngrantAndWithItsKey() {
        val owner = lab.app()
        val grantee = lab.app()
        val other = lab.app()
        val key = lab.newKey(owner, "shared")
        val grant = lab.newGrant(owner, byAlias("shared"), grantee)
        val otherGrant = lab.newGrant(owner, byAlias("shared"), other)
        assertEquals("ungrant", null, lab.ungrant(owner, byAlias("shared"), grantee).error)
        lab.assertFindsNothing("after ungrant", grantee, grant)
        lab.assertWorks("the other grantee after ungrant", other, otherGrant, key)
        assertEquals("deleteKey", null, lab.delete(owner, byAlias("shared")).error)
        lab.assertFindsNothing("after deleteKey", other, otherGrant)
        lab.newKey(owner, "shared")
        lab.assertFindsNothing("after deleteKey and a new key", other, otherGrant)
    }

    @Test
    fun aGrantEndsWhenKeystore2MakesOrImportsTheNewKey() {
        val owner = lab.app()
        val grantee = lab.app()
        fun granted() = lab.newKey(owner, "shared").let { lab.newGrant(owner, byAlias("shared"), grantee) }
        val beforeGenerate = granted()
        assertEquals(null, lab.generate(owner, "shared", ec(challenge = false), real = lab.realKey("real", 4711)).error)
        lab.assertFindsNothing("after a key of keystore2", grantee, beforeGenerate)
        val beforeImport = granted()
        assertEquals(null, lab.import(owner, "shared", lab.realKey("imported", 4712)).error)
        lab.assertFindsNothing("after an imported key", grantee, beforeImport)
    }

    @Test
    fun aGrantAllowsWhatItNamesAndNoMore() {
        val owner = lab.app()
        val grantee = lab.app()
        val key = lab.newKey(owner, "shared")
        val readOnly = lab.newGrant(owner, byAlias("shared"), grantee, MAY_GET_INFO)
        assertEquals("read", key, leafOf(lab.getKeyEntry(grantee, readOnly).keyEntry()).publicKey)
        assertEquals("use", PERMISSION_DENIED, lab.createOperation(grantee, readOnly).error)
        assertEquals("delete", PERMISSION_DENIED, lab.delete(grantee, readOnly).error)
        lab.assertWorks("granted again with more", grantee, lab.newGrant(owner, byAlias("shared"), grantee), key)
        val withDelete = lab.newGrant(owner, byAlias("shared"), grantee, MAY_DELETE)
        assertEquals("delete with the permission", null, lab.delete(grantee, withDelete).error)
        lab.assertFindsNothing("the owner after the grantee deleted the key", owner, byAlias("shared"))
    }

    /** The grantee began to sign before the owner replaced the key. */
    @Test
    fun anOperationBegunThroughAGrantGoesOnWithTheOldKey() {
        val owner = lab.app()
        val grantee = lab.app()
        val first = lab.newKey(owner, "shared")
        val begun = lab.createOperation(grantee, lab.newGrant(owner, byAlias("shared"), grantee)).operation()
        lab.newKey(owner, "shared")
        assertTrue("signature with the key it was begun with", begun.signsWith(first))
    }

    @Test
    fun grantsGivenAtTheSameMomentAllWork() {
        val owner = lab.app()
        val key = lab.newKey(owner, "shared")
        val grantees = List(8) { lab.app() }
        val grants = together(8) { lab.newGrant(owner, byAlias("shared"), grantees[it]) }
        grantees.zip(grants).forEach { (grantee, grant) -> lab.assertWorks("grantee $grantee", grantee, grant, key) }
    }

    /** The owner asks for a new key and for a grant at the same moment: the grant is for one of the two keys, whole. */
    @Test
    fun aGrantGivenWhileTheKeyIsReplacedIsForOneKey() {
        val owner = lab.app()
        val grantee = lab.app()
        repeat(20) { round ->
            val first = lab.newKey(owner, "shared")
            val results = together(2) { n -> if (n == 0) lab.generate(owner, "shared") else lab.grant(owner, byAlias("shared"), grantee) }
            val second = leafOf(results[0].metadata()).publicKey
            if (results[1].error != null) return@repeat
            val grant = results[1].descriptor()
            val entry = lab.getKeyEntry(grantee, grant)
            if (entry.error != null) return@repeat lab.assertFindsNothing("round $round", grantee, grant)
            assertTrue("round $round: a key of the owner", leafOf(entry.keyEntry()).publicKey.let { it == first || it == second })
            lab.assertWorks("round $round", grantee, grant, leafOf(entry.keyEntry()).publicKey)
        }
    }

    @Test
    fun theOldKeyIdOfTheOwnerDoesNotLeadToTheNewKey() {
        val owner = lab.app()
        val old = lab.generate(owner, "shared").metadata().key
        val new = lab.generate(owner, "shared").metadata()
        lab.assertFindsNothing("the old key id", owner, byId(DOMAIN_KEY_ID, old.nspace))
        lab.assertWorks("the new key id", owner, byId(DOMAIN_KEY_ID, new.key.nspace), leafOf(new).publicKey)
        lab.restart()
        lab.assertFindsNothing("the old key id after a restart", owner, byId(DOMAIN_KEY_ID, old.nspace))
        lab.assertWorks("the new key after a restart", owner, byAlias("shared"), leafOf(new).publicKey)
    }
}
