# Tricky Store OSS: fork changelog

Changes of this fork's Forgejo builds on top of upstream Tricky Store OSS, oldest first. Upstream's own release notes are in `changelog.md`.

## Fork build (Forgejo)

- Keybox: an EC private key in SEC1 form (`EC PRIVATE KEY`) without its optional public key now loads; the public key is derived from the private key instead of the keybox being rejected.
- Software key operations: the RSA signing (Digest NONE) and decryption engines end the operation with KM_ERROR_INVALID_INPUT_LENGTH when the input is longer than the key allows, instead of a later VERIFICATION_FAILED or a raw provider exception.
- Supervisor (service.sh): two workers reclaiming the same stale lock from an earlier boot can no longer both start the daemon; the stale lock is renamed off the lock path before it is deleted.

## Fork fixes after v3.1.0-274-1a49e77-release-ci7

- Verified boot hash: the hash chosen at daemon start (TEE hash or random) is kept and used for generated and hacked attestations when `ro.boot.vbmeta.digest` is already set to something other than a 64-hex digest and cannot be replaced; before, the builders read only the property and got no hash (DEROctetString(null) throws).
- Software key operations: RSA encryption and decryption with a signature padding (PSS or PKCS#1 v1.5 signing) now end with KM_ERROR_UNSUPPORTED_PADDING_MODE at begin, as in the AOSP reference KeyMint, instead of running as raw or PKCS#1 decryption.
- Keybox: a `Certificate` placed directly under `Key` after the `CertificateChain` now rejects the keybox (the previous snapshot stays loaded) instead of being appended to the chain.

## Fork fixes after v3.1.0-290-f2480b7-release-ci8

- Generated certificates: the forged attestation certificate is signed with SHA-256, as the AOSP reference KeyMint signs every certificate, instead of with the first digest the key authorizes (SHA-1, SHA-384 or SHA-512 keys got a matching signature algorithm).
- Software key operations: a padding, digest, block mode or MGF digest that begin() names but the key does not authorize now ends with the INCOMPATIBLE_* code the KeyMint VTS expects (INCOMPATIBLE_PADDING_MODE, INCOMPATIBLE_DIGEST, INCOMPATIBLE_BLOCK_MODE, INCOMPATIBLE_MGF_DIGEST) instead of UNSUPPORTED_*; values the request leaves out keep UNSUPPORTED_*.
- Software key operations: ECDSA signing with Digest NONE is now served (the first key-size bytes of the input are signed, as in the AOSP reference KeyMint) instead of being refused with a digest error.
- Software key operations: raw RSA signing and unpadded RSA decryption of an input whose value is not below the modulus now end with KM_ERROR_INVALID_ARGUMENT, as in the AOSP reference KeyMint, instead of KM_ERROR_VERIFICATION_FAILED.
- Generated certificates: a multi-part subject requested with Tag::CERTIFICATE_SUBJECT is kept in its requested RDN order; before, it came out reversed.
- Software key operations: RSA signing with an encryption padding (OAEP or PKCS#1 v1.5 encryption) now ends with KM_ERROR_UNSUPPORTED_PADDING_MODE at begin, as in the AOSP reference KeyMint, instead of producing a PKCS#1 v1.5 signature.
- Software key operations: RSA signing with PaddingMode NONE and Digest NONE now returns the raw RSA result of the input zero-padded to the key size, as the AOSP reference KeyMint does, instead of a PKCS#1 v1.5 padded signature.

## Fork fixes after v3.1.0-303-91a5a41-release-ci9

- Key deletion: deleting by alias a key the module generated in software now also deletes a real keystore2 key stored under the same alias, instead of leaving it to come back on the next read; when keystore2 holds no key under that alias the delete still succeeds.

## Fork fixes after v3.1.0-306-cccc3da-release-ci10

- Grant removal: removing by alias a grant of a key the module generated in software now also removes a real keystore2 grant of a real key stored under the same alias, instead of leaving the grantee its access; when keystore2 holds no key under that alias the removal still succeeds.
- Key deletion and grant removal: when the record of pending forwarded deletions and grant removals is full (256 within 60 s), an alias deletion or grant removal of a key the module generated in software still reaches keystore2, so a real key or grant under the same alias is removed; before, it was answered with success and the real key or grant stayed. In that case an alias that held only the software key gets keystore2's own KEY_NOT_FOUND.

## Fork fixes after v3.1.0-314-e000995-release-ci11

- Key count: the number of keys keystore2 reports for an app (KeyStore.size()) now includes the keys the module generated in software for it, as the alias list (KeyStore.aliases()) already did; before, the count left them out. A software key whose alias also names a real keystore2 key is counted twice.

## Fork changes after v3.1.0-319-98d8f3f-release-ci12

- Keybox: when `keybox.xml` is rejected, the log line now names the parser's reason (for example `XmlPullParserException: Incomplete certificate chain`) instead of only the exception class. Errors raised outside the keybox parser (PEM and certificate decoding) are still named by class only, so no keybox content reaches the log.
- Keybox: each certificate of a loaded keybox whose validity has ended is now reported with a warning that names its algorithm, its position in the chain and its expiry date (for example `Keybox EC certificate 1 of 2 expired on 2026-01-08 00:46:09 UTC`); the keybox still loads. The bundled AOSP sample keybox triggers it: its EC intermediate expired on 2026-01-08.
- Release builds: the JVM unit tests (`:app:testDebugUnitTest`) now run in the same Gradle invocation as `assembleRelease`; a failing test stops the release before a zip is taken, as a failing shell test already did.
- `security_patch.txt`: when the file loads, a line that is ignored (no `key=value` in a multi-line section, or a key other than `system`, `vendor`, `boot` and `all`) and a value no attestation can use (for example `2025-13-01`) are each reported with a warning that names the line and its section; before, they were dropped silently or reported only on every attestation. Date placeholders are checked against the day the file loads. What loads is unchanged.
- Changelog: the fork's entries moved from `changelog.md` to this file, which the update feed now links; `changelog.md` is upstream's file again, so upstream releases that rewrite it no longer collide with the fork's entries.
- Supervisor: when `service.sh` gives up restarting the daemon (restart limit or failure budget reached), the module's description in the root manager now starts with `Daemon stopped by the supervisor (see logcat -s TrickyStoreOSS).`; before, a stopped daemon was visible only in the log. The supervisor takes the note off when it starts again.
- CI: every push to `main` now runs the shell tests (`tests/run.sh`) as an unprivileged user, without any secret; the release's own `update.json` commit does not start it. The JVM unit tests stay in the release build.
- Build: the Gradle wrapper now checks the downloaded distribution against Gradle's published SHA-256 (`distributionSha256Sum`), and Gradle checks every dependency and plugin it downloads against the SHA-256 values in `gradle/verification-metadata.xml`; a file that differs stops the build.

## Fork changes after v3.1.0-342-0da782c-release-ci14

- Leaf hack: a key an app generates with its own attest key (a real keystore2 key) now keeps the certificate keystore2 issued for it; the leaf hack no longer re-signs that leaf under the keybox, in the generateKey reply and in later reads of the key (getKeyEntry by alias, by key id, or by an app the key was granted to), so the app's check of the leaf against its attest key succeeds. A later key under the same alias generated without an attest key gets the leaf hack again. The daemon keeps this in memory only: after a daemon restart, reads of such a key get the leaf hack again.
- Leaf hack: a key an app imports with its own attest key (importKey with a real keystore2 attest key) likewise keeps keystore2's certificate on later reads (getKeyEntry by alias, by key id, or by an app the key was granted to) instead of having its leaf re-signed under the keybox; a later import or key under the same alias without an attest key gets the leaf hack again.

## Fork fixes after v3.1.0-348-b2d1f44-release-ci18

- Leaf hack: a key an app generated or imported with its own attest key now keeps keystore2's certificate after a daemon restart too (and so after every reboot); before, the daemon remembered such keys only while it ran, and reads after a restart had the leaf re-signed under the keybox again. Reads (getKeyEntry by alias, by key id, or by an app the key was granted to) now tell such a key from keystore2's reply itself: keystore2 returns a leaf signed by an attest key without an attestation chain, so a chain of one certificate carrying the attestation extension is left unchanged. Leaves keystore2 returns with an attestation chain still get the leaf hack.

## Fork changes after v3.1.0-353-36355d1-release-ci20

- Keybox: a loaded keybox is now checked for a private key that does not belong to the first certificate of its chain (`Keybox EC private key does not match certificate 1`) and for a certificate that is not signed by the next one (`Keybox EC certificate 1 is not signed by certificate 2`); each is reported with a warning and the keybox still loads, as before. The load line now names the algorithms that loaded, for example `Successfully updated 2 keyboxes (EC, RSA)`.
- Installer: every install or update now prints a notice while the active `keybox.xml` is still the bundled AOSP software sample (`! The active keybox is the bundled AOSP software sample, not a hardware keybox`, followed by the path to put your own keybox at); before, only the first install mentioned the sample. The installer never changes an existing keybox.
- `target.txt`: a package named on more than one line is now reported with a warning that names it and the line that wins (`target.txt: com.example.app listed more than once; using 'com.example.app!'`); before, the earlier line was dropped silently. The last line still wins.

## Fork fixes after v3.1.0-359-529b2ec-release-ci22

- Release: when a commit lands on `main` while a release runs, the release's `update.json` commit is now made again on the new tip of `main` and pushed (up to five tries); before, the refused push ended the run with the release published but `update.json` still naming the previous version, so the root manager offered no update until the next release.
- Logging: the daemon checks on every log line whether logd runs (`init.svc.logd`); before, it checked once, at its first log line, and when logd was not running then, the daemon logged nothing until it was restarted.

## Fork changes after v3.1.0 (364-a48446d-release)-ci24

- Build: the module is now built with Android NDK r30 (30.0.16248370), the native code and the static libc++ it links (`org.lsposed.libcxx` 30.0.16248370) both; before, both came from NDK r29 (29.0.14206865), as upstream still pins. The r30 libc++ is built without iostreams and locales; the native code uses none, so the build only replaces `<iostream>` with `<ostream>` in two bundled AOSP headers, changes String8's `operator<<`, which the module never calls, to match, and adds a missing `<cstdlib>` include. What the module does is unchanged.

## Fork changes after v3.1.0 (370-798a137-release)-ci29

- Key generation: an RSA key request the module answers itself with a size outside 512 to 4096 bits or not divisible by 8 now ends at once with KM_ERROR_UNSUPPORTED_KEY_SIZE, and one with a public exponent below 3 or even with KM_ERROR_INVALID_ARGUMENT; before, an exponent of 1 or a huge size kept the daemon and keystore2 computing for minutes or without end, and a few such requests stopped the key store for all apps. A request without an exponent still gets 65537.
- Software key operations: one app can hold at most 16384 operations of keys the module generated in software, finished ones it has not let go of included; one more ends with BACKEND_BUSY, on which the Android framework waits and asks again or tells the app to. Before, an app that kept asking could use up the daemon's references and end it for all apps.
- Grants: a grant of a key the module generated in software now ends when the owner generates a new key under the same alias, as in keystore2; before, the app it was given to could read and use the new key. An update of the certificate keeps the grants.
- Software keys: the records of the keys the module generated in software for one app (uid) may now take at most 8 MiB together; a key or certificate update above that fails with an error, as any other that cannot be saved, unless it does not make the key's own record larger. At the start, what an app has above 8 MiB is left on disk and not loaded, with one log line for the app; deleting such a key, or a new key under its alias, removes it from the disk. Records kept from an earlier owner of the uid do not count, except those that cannot be read, and end in the same way. Before, one app could store records without a limit, and the daemon ran out of memory loading them, so that no app got its software keys.
- Software keys: the daemon no longer keeps an entry in memory for every key alias an app ever named, also refused and deleted ones; before, an app could fill the daemon's memory with them.
- Software keys: when the package manager dies (a soft reboot), the daemon now ends and the supervisor starts it again, which compares the owner of every saved key anew; before, the daemon went on, and an app that got the uid of an app uninstalled meanwhile could use the old app's software keys until the next daemon restart.
- Injection: the module now looks for the key store process (`keystore2`, on Android 10 and 11 `keystore`) among the processes of the key store's own user (uid 1017); before, an app that gave a process of its own that name could be taken for it, and the injection failed or went into the app.
