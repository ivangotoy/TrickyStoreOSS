# Tricky Store OSS

*A trick of Keystore they forgot to hide.*

A fully open-source, FOSS alternative to the proprietary [TrickyStore](https://github.com/5ec1cff/TrickyStore) Magisk module.

---

## Why this exists

TrickyStore's author has a track record of [violations and questionable practices](docs/5ec1cff-violations.md)

So this is a complete rewrite from scratch, built on:

- The projects credited in [Acknowledgements](#acknowledgements)
- Official changelogs and the expected behavior of newer releases
- Original fixes and features carried over from an earlier fork of the old codebase

Licensed under **GPLv3** and it stays that way.

---

## Features

- 100% FOSS, no closed-source components
- Matches the proprietary implementation's behavior and feature set as closely as possible

## Requirements

- Android 10+

---

## Installation

1. Flash the module and reboot
2. *(Optional)* Place an unrevoked hardware keybox at `/data/adb/tricky_store/keybox.xml` for extended integrity
3. *(Optional)* Customize target packages in `/data/adb/tricky_store/target.txt`
4. *(Optional)* Customize the security patch level in `/data/adb/tricky_store/security_patch.txt`

All config files take effect immediately — no reboot needed after step 1.

---

## Configuration

### `keybox.xml`

```xml
<?xml version="1.0"?>
<AndroidAttestation>
    <NumberOfKeyboxes>1</NumberOfKeyboxes>
    <Keybox DeviceID="...">
        <Key algorithm="ecdsa|rsa">
            <PrivateKey format="pem">
-----BEGIN EC PRIVATE KEY-----
...
-----END EC PRIVATE KEY-----
            </PrivateKey>
            <CertificateChain>
                <NumberOfCertificates>...</NumberOfCertificates>
                <Certificate format="pem">
-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----
                </Certificate>
                <!-- more certificates -->
            </CertificateChain>
        </Key>
    </Keybox>
</AndroidAttestation>
```

Without a keybox of your own, the installer places the public AOSP software-attestation sample keybox there. It is a software sample, not a hardware keybox, and the intermediate certificate of its EC chain expired on 2026-01-08. While that sample is the active keybox, every install or update of the module prints a notice saying so in the install log. The daemon logs a warning for every expired certificate of a loaded keybox. It also warns when a private key does not match the first certificate of its chain, or when a certificate is not signed by the next one in the chain; such a keybox still loads, but the chains built from it fail verification. The load line names the algorithms that loaded (for example `Successfully updated 2 keyboxes (EC, RSA)`). When a keybox is rejected, the previous one stays loaded and the log line names the reason.

### `target.txt` — mode selection

Tricky Store OSS supports two modes: **leaf certificate hacking** and **certificate generation**. On TEE-broken devices, leaf hacking won't work since the leaf certificate can't be retrieved from TEE. The module picks the right mode automatically per device.

Leaf hacking leaves a key alone when the app generated or imported it with an attest key of its own from the real keystore: that leaf is signed by the app's attest key, not by the keybox, so the app gets keystore2's certificate unchanged. The module tells such a key from keystore2's reply (the leaf comes without an attestation chain), so this holds after a reboot or daemon restart too.

Override per package with a suffix:

| Suffix | Behavior |
|--------|----------|
| *(none)* | Automatic mode |
| `?` | Force leaf hacking |
| `!` | Force certificate generation |

```
# target.txt
com.google.android.gsf              # automatic
io.github.vvb2060.keyattestation?   # leaf hacking
com.google.android.gms!             # certificate generation
```

A package listed on more than one line keeps the mode of its last line; the daemon logs a warning for each repeat, naming the line that wins.

### `security_patch.txt`

Optional. Lives at `/data/adb/tricky_store/security_patch.txt`. It sets the three patch levels a spoofed attestation reports: `osPatchLevel` (system), `vendorPatchLevel`, and `bootPatchLevel`. It only changes KeyAttestation output, not system properties. Changes apply on save, so no reboot is needed.

Lines starting with `#` are comments, and blank lines are ignored.

#### Global and per-package

Settings above a package header are considered global and is the default for every app. A package header (`[package.name]`) on its own line targets one app; everything below it applies only to that app until the next header. This lets you give different apps different dates, for example an old system date for `com.google.android.gms` and a recent one everywhere else.

A package inherits anything it does not set from the global block. For example: `[com.google.android.gms]` block that sets only `system=` still picks up the global `vendor=` and `boot=`.

#### Keys and dates

The keys are `system`, `vendor`, `boot`, and `all`. `all` sets all three at once and any single key overrides it.

Dates can be written as `YYYY-MM-DD`, `YYYYMMDD`, `YYYY-MM`, or `YYYYMM`. A value that is no valid date or keyword makes attestations omit that patch level. `YYYY`, `MM`, and `DD` work as placeholders for the current year, month, and day; they resolve on every attestation, so `YYYY-MM-05` always lands on the 5th of the current month. A level that is set nowhere behaves like `prop`.

When the file loads, every line it ignores (a line without `key=value` in a multi-line section, an unknown key) and every value no attestation can use is reported once in the log as a `security_patch.txt:` warning. Date placeholders are checked against the day the file loads.

#### Special keywords

- `no` omits that patch level tag entirely. The attestation reports nothing for it.
- `device_default` keeps the device's real value for that component. With leaf hacking that is the value in the TEE certificate; generated certificates have no real value, so all three levels fall back to the system security patch (`ro.build.version.security_patch`).
- `prop` mirrors the system security-patch prop (`ro.build.version.security_patch`). It is kept for backward compatibility; `device_default` is the more accurate name for new configs.

#### Examples

Simple form, one date for all three levels:

```
20241101
```

Per partition:

```
# system patch level
system=202411
# report nothing for boot
boot=no
# vendor, alternate date format
vendor=2024-11-01
# keep the device's real boot level instead
# boot=device_default
```

Per-package overrides:

```
# global default for every app
system=YYYY-MM-05
vendor=device_default
boot=no

# GMS needs the old print date for a legacy <A13 STRONG verdict
[com.google.android.gms]
system=2024-10-01

# a demo app with its own set
[org.app.demo]
all=2025-09-15
boot=device_default
```

GMS overrides only `system`; it inherits `vendor=device_default` and `boot=no` from the global block. The demo app sets all three to `2025-09-15` via `all`, then carves boot back out to the real device value.

> This only affects KeyAttestation results. `resetprop` can be used separately if you need to change system properties.

### `tee_status`

Written by the daemon, not read: `/data/adb/tricky_store/tee_status` records the result of the start-up attestation probe that automatic mode is based on. It is written when an app first uses the keystore and rewritten when a background re-probe reaches a final result.

```
status=AVAILABLE|FAILED|UNAVAILABLE
category=none|<failure category>
serviceErrorCode=none|<keystore2 error code>
teeBroken=false|true|unknown
```

`AVAILABLE` selects leaf hacking, `FAILED` certificate generation; `UNAVAILABLE` (probe not finished, for example keystore2 not ready yet) leaves automatic-mode packages alone until a re-probe ends with `AVAILABLE` or `FAILED` (Android 12 and newer, at most six re-probes per daemon start).

### Logs

The daemon and the injected library log to logcat with the tag `TrickyStoreOSS`:

```
logcat -s TrickyStoreOSS
```

Keybox loading, `security_patch.txt` warnings and the probe result are reported there. The supervisor in `service.sh` writes a line for every daemon exit to the same log. When the supervisor gives up restarting the daemon, it also puts `Daemon stopped by the supervisor (see logcat -s TrickyStoreOSS).` in front of the module's description, so the root manager shows it; the next boot takes it off.

---

## Building

The module zip is built with Gradle (JDK 26, Android SDK with NDK and CMake 3.28 or newer), with the submodules checked out:

```
git submodule update --init --recursive
./gradlew assembleRelease
```

The zip is written to `out/`. This plain build uses the NDK r29 that upstream pins; the released zips are built with NDK r30, which `build()` in `.forgejo/module-ci.conf` sets before it calls Gradle. This fork's changes on top of upstream are listed in [FORK-CHANGELOG.md](FORK-CHANGELOG.md), which the module's update feed links as its changelog; `changelog.md` holds upstream's release notes.

Gradle checks the wrapper distribution against `distributionSha256Sum` in `gradle/wrapper/gradle-wrapper.properties` and every downloaded dependency against `gradle/verification-metadata.xml`. After changing the Gradle version, update `distributionSha256Sum` from the `.sha256` file Gradle publishes next to the distribution; after changing a dependency or plugin, regenerate the metadata from an empty Gradle home:

```
./gradlew --no-configuration-cache --write-verification-metadata sha256 :app:testDebugUnitTest assembleRelease
```

## Tests

- Shell tests of the module scripts and the release tooling: `sh tests/run.sh` (POSIX sh, bash, dash or busybox ash; cases whose tools are missing are skipped).
- JVM unit tests of the daemon: `./gradlew :app:testDebugUnitTest`.

The release build runs both and stops on a failing test.

On this forge, every push to `main` also runs the shell tests (`.forgejo/workflows/tests.yml`), so a failing test shows up before a release is started.

---

## Contributing

PRs welcome. Thanks for backing real open-source work.

## Acknowledgements

- [BootloaderSpoofer](https://github.com/chiteroman/BootloaderSpoofer) *(dead, relies on forks/mirrors)*
- [FrameworkPatch](https://github.com/chiteroman/FrameworkPatch) *(dead, relies on forks/mirrors)*
- [KeyAttestation](https://github.com/vvb2060/KeyAttestation)
- [KeystoreInjection](https://github.com/aviraxp/Zygisk-KeystoreInjection)
- [PLTI](https://github.com/PerformanC/PLTI)
- [LSPosed](https://github.com/LSPosed/LSPosed)
- [PlayIntegrityFork](https://github.com/osm0sis/PlayIntegrityFork)

## More KernelSU modules

Check out my other great KernelSU modules here: https://git.digtvbg.com/explore/repos?q=kernelsu-module&topic=1
