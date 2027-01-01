# pyloros-java

Java 17+ binding for the libpyloros remote client C ABI 1.0
(`include/pyloros/pyloros.h` in the core repository, frozen at SHA-256
`3658113f89737a6a729fed95d00d111c83b8eeab5e18026baea500ad1dc61c4e`).

Version 1.5.2 is for libpyloros 1.5.2. Add the classes and the native libraries for
each platform on which your application runs:

```xml
<dependency>
  <groupId>ie.klatt.pyloros</groupId>
  <artifactId>pyloros</artifactId>
  <version>1.5.2</version>
</dependency>
<dependency>
  <groupId>ie.klatt.pyloros</groupId>
  <artifactId>pyloros</artifactId>
  <version>1.5.2</version>
  <classifier>natives-linux-x86_64</classifier>
  <scope>runtime</scope>
</dependency>
```

| Classifier | Platform |
| --- | --- |
| `natives-linux-x86_64`, `natives-linux-aarch64` | Linux with glibc 2.38 and `GLIBCXX_3.4.32` or newer, for example Ubuntu 24.04 |
| `natives-macos-aarch64`, `natives-macos-x86_64` | macOS 15 or newer, Apple silicon and Intel |
| `natives-windows-x86_64` | Windows 10 or newer on x64 |

Each of these JARs has libpyloros from the
[core release](https://github.com/mateusz-klatt/pyloros/releases) and the JNI bridge.
The macOS files are signed with an Apple Developer ID and notarized. The Windows files
have an Authenticode signature. `NativeLibraries.loadBundled` loads them.
The [GitHub releases](https://github.com/mateusz-klatt/pyloros-java/releases) have the
same files as Maven Central.

Starting with 1.3.1, the release workflow signs the SDK, sources, Javadoc and
all five native JARs with the project’s Certum code signing certificate. To
check a downloaded JAR, use `jarsigner -verify -strict -verbose -certs FILE.jar`
and check the signer. Each JAR and the POM also have a detached OpenPGP
signature (`.asc`). See [release verification](docs/releasing.md#jar-signatures).

## Layout

| Path | Contents |
| --- | --- |
| `native/include/pyloros/pyloros.h` | Copy of the frozen header, checked by `run-tests.sh` |
| `native/jni/pyloros_jni.c` | JNI bridge. `JNI_OnLoad` checks the ABI and binds methods with `RegisterNatives` |
| `native/mock/pyloros_mock.c` | Scripted libpyloros test double, no network or reader |
| `src/main/java/ie/klatt/pyloros` | Public API: `NativeLibraries`, `RemoteClient`, `AuthenticationRequest`, `PromptHandler`, `AuthenticationResult` |
| `src/test/java/ie/klatt/pyloros` | JUnit 5 contract tests through the real bridge; fresh-JVM probes for loading and ABI checks |
| `examples/` | Standalone console demo (`--demo` loopback simulation and real `serve-proxy` mode), kept outside the SDK JAR |
| `native/asan-jvm/bin/java` | JVM wrapper that injects the ASan runtime for `run-sanitizers.sh` |
| `docs/` | [How the native libraries are loaded](docs/native-loader.md) and [how a release is made](docs/releasing.md) |

## Use

```java
NativeLibraries.load(dir.resolve("libpyloros.so"), libSha256,
                     dir.resolve("libpyloros_jni.so"), jniSha256);
try (RemoteClient client = RemoteClient.open(Path.of("/etc/myapp/pyloros/remote.conf"))) {
    AuthenticationRequest req = AuthenticationRequest.builder()
            .account(sessionPseudonym)          // local only, never sent
            .keys(registry.keysFor(account))    // trusted snapshot, registry order
            .build();                           // PIV only by default
    AuthenticationResult r = client.authenticate(req, prompt -> ui.showAndWait(prompt));
    if (r.isVerified()) { /* check session, operation, revocation; commit once */ }
}
```

* `NativeLibraries.load` needs both files in one directory. On POSIX that directory and
  every parent must be owned by root or the current user and not writable by group or
  others; each file is a regular file with the expected SHA-256. On macOS, an access
  list (`chmod +a`) that allows anything but reading is refused, too. A shared temporary
  directory such as `/tmp` (mode 1777) is refused by design: install both libraries in
  a directory of their own, for example one created with mode 0700 or 0755 under the
  application's install root. On Windows, **both `pyloros.dll` and `pyloros_jni.dll`
  must reside in one protected directory on a directly mounted local disk** (never on a
  UNC share, mapped network drive, `subst` alias, or untrusted junction/reparse path);
  both files, the directory, and every ancestor directory up to the volume root must be
  owned by the current user, `SYSTEM`, `Administrators`, or `TrustedInstaller`, with no
  write, add-file, delete, delete-child, `WRITE_DAC`, or `WRITE_OWNER` rights granted to
  other SIDs. Note the Windows boundary: Java rejects UNC/device prefixes and verifies
  both SHA-256 digests from no-share handles before loading anything, whereas raw DACLs
  and local-disk handle checks (`GetDriveTypeW`, `QueryDosDeviceW`,
  `FileRemoteProtocolInfo`, `GetFinalPathNameByHandleW`) run natively inside the bridge
  immediately after `System.load(bridge)` and before `pyloros.dll` is loaded — so
  refusal of a mapped network drive (`Z:\`) or `subst` alias happens only after the
  bridge image is mapped, permanently refusing further loads in that JVM. A repeated
  call must give the same paths and digests. The reasons and the details are in
  [How the native libraries are loaded](docs/native-loader.md).
* `NativeLibraries.loadBundled(directory)` takes both files from the
  `natives-<platform>` JAR on the class path, extracts them into a subdirectory of
  `directory` and loads them with the digests recorded in the main JAR. The rules above
  apply to that directory. On Windows, use one inside the user profile, for example under
  `%LOCALAPPDATA%`, never `ProgramData` or a shared directory: the bridge checks
  permissions only after the files are written. The digests detect changed files on disk,
  not a replaced JAR. Without a JAR for the current platform the call fails.
* `VERIFIED` is reported only after this binding saw its own display ACK succeed.
* `PromptHandler.display` must return only after the prompt is on screen; throw on failure.
* A proof that arrived before the display ACK is `EARLY_RESPONSE` unless
  `allowResponseBeforeAck(true)` is set.
* EMV profiles need `allowedProfiles(...)`; the application must check the password
  before the attempt and keep a persistent per-account lockout.
* `authenticateAsync` returns a `CompletableFuture`; cancelling it cancels the native attempt.
* `close()` releases without waiting; `drain(Duration)` stops new work and waits.

## Test

```sh
JAVA_HOME=/path/to/jdk17 ./run-tests.sh        # CMake, then mvn verify
JAVA_HOME=/path/to/jdk17 PYLOROS_COVERAGE=1 ./run-tests.sh  # Linux with GCC and gcovr
JAVA_HOME=/path/to/jdk17 ./run-sanitizers.sh   # same tests, native side with ASan+UBSan
# MVN=/path/to/mvn selects a Maven other than the one on PATH
```

With `PYLOROS_COVERAGE=1` the run fails if the tests miss a line or a branch of
`native/jni/pyloros_jni.c`. What no test can reach, such as a failed `malloc`, is marked there
with the reason. The Windows loader (`pyloros_win_loader.c`) is tested, but not measured.

### Against the real libpyloros

Tests tagged `mock` need the test double. `RealLibraryTest` (tag `real-lib`) needs the
real library: it starts a TLS 1.3 stub of the remote reader on 127.0.0.1. The stub uses
a throwaway CA and synthetic P-256 keys generated with the JDK's `keytool`, kept under
a fresh `target/real-lib-it-*` directory (0700), deleted afterwards. No card or reader is needed.

```sh
cmake -S native -B build/real -DPYLOROS_REAL_LIBRARY=/path/to/libpyloros.so
cmake --build build/real
mvn verify -Preal-lib -Dpyloros.nativeDir="$PWD/build/real"
```

The real library is copied next to the bridge as `libpyloros.so` (`libpyloros.dylib` on
macOS). Its soname or install name must match that file name. The JaCoCo floors apply only
to the test-double run. On Linux, CI runs the `real-lib` profile and the console demo
against a pinned build of libpyloros (`scripts/test_demo.sh`). The Windows job runs the
contract tests with the test double and without the JaCoCo floors, then the `real-lib`
profile with the released library that `native/core-release.sha256` pins. It checks the
imports of `pyloros_jni.dll` both times. On macOS, this CI uses only the test double. The
release workflow (`natives.yml`) runs the `real-lib` profile on all five platforms with the
released library.

## CI

`.github/workflows/ci.yml` runs `run-tests.sh` and `run-sanitizers.sh` on Linux and macOS,
verifies the `release` Maven profile packaging (`-sources.jar`, strict `-Xdoclint:all`
`-javadoc.jar`, and ephemeral GPG signature verification), and submits the Java JaCoCo
report, the JNI compilation database and the Linux gcovr report (`build/native-coverage.xml`)
to SonarQube Cloud (`mateusz-klatt_pyloros-java`). CI requires zero findings and zero open
hotspots. The Sonar job needs `SONAR_TOKEN` and a same-repository revision.

## Releasing

Signed Maven Central publishing is configured behind the opt-in `-P release` Maven profile
and the manual `.github/workflows/release.yml` workflow (`environment: maven-central`,
default `dry_run=true`). See [docs/releasing.md](docs/releasing.md) for the owner setup
steps (Central Portal DNS verification for `ie.klatt`, GPG keyserver upload, and the
environment secrets).

### Approving with a YubiKey

Live runs default to a PIV token on the operator's reader. The optional
`emv` profile accepts one of the operator's enrolled Mastercard CDA or
Visa fDDA cards. Both bind only four challenge bytes, so the protected
environment review is the primary control for EMV. See the
[approval settings](docs/releasing.md#physical-approval) before opting in.
These pictures come
from [a reader check on 17 December 2026](https://github.com/mateusz-klatt/pyloros-java/actions/runs/50047697807).
It approved nothing for publication and uploaded nothing to Maven Central.

Pyloros Tray on Windows shows the client and a one-time code:

![Pyloros Tray dialog for client github-java with code 4YZ6-MZW3, 54 seconds remaining and a Reject button](docs/images/tray-approval.png)

After the YubiKey was presented, GitHub Actions verified the PIV P-256 proof:

![GitHub Actions run "Maven gate · Physical reader check" with the physical PIV approval job passed](docs/images/physical-reader-check.png)

See [docs/releasing.md](docs/releasing.md#physical-approval) for the procedure.

## Licence

Apache-2.0. See `LICENSE`.
