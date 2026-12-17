# Pyloros Java Console Demo (`examples/`)

Standalone command-line application demonstrating possession-factor authentication
through **only the public `ie.klatt.pyloros` SDK API**
(`NativeLibraries`, `RemoteClient`, `AuthenticationRequest`, `PromptHandler`,
`AuthenticationResult`, `AccountKey`, `Profile`, `Outcome`, `PylorosException`).

All files under `examples/` stay strictly outside the published `pyloros` SDK JAR
(enforced by `JarLicenseIT`).

## Modes

1. **Real mode (default)** — connects over mTLS 1.3 (protocol v3) to a running
   `pylorosctl serve-proxy` endpoint configured in `remote.conf`, displays the
   TLS-verified reader DNS name and 40-bit EKM comparison code (`XXXX-XXXX`),
   flushes console output strictly before returning from `PromptHandler` (so the
   display acknowledgement happens only after the prompt is on screen), and
   verifies the hardware signature locally against trusted public key PEM files.
   **Real mode never falls back to simulation on error.**
2. **Simulation mode (`--demo`)** — starts an ephemeral `127.0.0.1:0` TLS 1.3
   protocol v3 reader stub with throwaway EC P-256 certificates and synthetic
   token keys generated per run inside a private temporary directory (`0700` on
   POSIX; protected SID-only DACL on Windows) that is deleted unconditionally on
   exit (including when interrupted via `Ctrl-C` / `SIGINT`, coordinated with a
   bounded `CountDownLatch` shutdown hook without `sun.misc.Signal`). Every
   prompt and decision line is explicitly labeled
   `[SIMULATION / DEMO — NO HARDWARE]`. `--demo` follows the standard production
   acknowledgement policy (`102 Processing` -> prompt display & ACK -> `~1 s`
   delay -> `200 OK` / `403`) and cannot be combined with `--config` or `--key`.

## Prerequisites

1. **JDK 17 or newer** (`java`, `javac`, `keytool`) and **Maven 3.9+**.
2. **Protected native library directory** containing both the core C ABI library
   (`libpyloros.so` / `libpyloros.dylib` / `pyloros.dll`) and the JNI bridge
   (`libpyloros_jni.so` / `libpyloros_jni.dylib` / `pyloros_jni.dll`) built
   against it, with trusted SHA-256 digests supplied via `--library-sha256` and
   `--bridge-sha256` (or `PYLOROS_LIBRARY_SHA256` / `PYLOROS_BRIDGE_SHA256` —
   never read from an untrusted file next to the binaries):
   - **Linux / macOS**: the directory and every ancestor directory up to `/` must
     be owned by `root` or the current user and not writable by group or others
     (do not place libraries directly in `/tmp` `1777`).
   - **Windows**: both DLLs must reside on a **directly mounted local disk**
     (never a UNC share, mapped network drive, `subst` alias, or untrusted
     junction); both DLLs, the directory, and every ancestor directory up to the
     volume root (`C:\`) must be owned by the current user, `SYSTEM`,
     `Administrators`, or `TrustedInstaller`, with no write/add-file/delete/DAC/owner
     rights granted to any other SID.

## Build the SDK JAR, Example Classes, and JNI Bridge

From the `pyloros-java` repository root:

### Linux / macOS

```sh
mvn -B -q install -DskipTests
mvn -B -q -f examples/pom.xml compile

mkdir -p "$HOME/.local/lib/pyloros-java"
chmod 700 "$HOME/.local/lib/pyloros-java"
cmake -S native -B build/real -DCMAKE_BUILD_TYPE=Release \
  -DPYLOROS_REAL_LIBRARY=/path/to/libpyloros.so
cmake --build build/real
cp build/real/libpyloros* "$HOME/.local/lib/pyloros-java/"
chmod 500 "$HOME/.local/lib/pyloros-java"/libpyloros*

# Linux
sha256sum "$HOME/.local/lib/pyloros-java"/libpyloros*
# macOS
shasum -a 256 "$HOME/.local/lib/pyloros-java"/libpyloros*
```

### Windows (PowerShell, x64 Native Tools environment)

```powershell
mvn -B -q install -DskipTests
mvn -B -q -f examples\pom.xml compile

$LibDir = "$HOME\pyloros-java-native"
New-Item -ItemType Directory -Force -Path $LibDir | Out-Null
$Sid = (& "$env:SystemRoot\System32\whoami.exe" /user /fo csv /nh | ConvertFrom-Csv -Header User,Sid).Sid
& "$env:SystemRoot\System32\icacls.exe" $LibDir /inheritance:r `
  /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*${Sid}:(OI)(CI)F"

cmake -S native -B build\real -DCMAKE_BUILD_TYPE=Release `
  -DCMAKE_MSVC_RUNTIME_LIBRARY=MultiThreaded `
  -DPYLOROS_REQUIRE_SYSTEM_DLLS_ONLY=ON `
  -DPYLOROS_REAL_LIBRARY=C:\path\to\pyloros.dll
cmake --build build\real --config Release
Copy-Item build\real\Release\pyloros.dll, build\real\Release\pyloros_jni.dll -Destination $LibDir
Get-FileHash "$LibDir\pyloros.dll", "$LibDir\pyloros_jni.dll" -Algorithm SHA256
```

## Run Without Hardware (`--demo`)

### Linux / macOS (`:` classpath separator)

```sh
java -cp "target/pyloros-0.1.0-SNAPSHOT.jar:examples/target/classes" \
  ie.klatt.pyloros.example.PylorosConsoleDemo \
  --library-dir "$HOME/.local/lib/pyloros-java" \
  --library-sha256 "<LIB_SHA256>" \
  --bridge-sha256 "<JNI_SHA256>" \
  --demo --demo-scenario verified
```

Other simulated scenarios (`rejected`, `not-verified`, `timeout`, `cancel`):

```sh
java -cp "target/pyloros-0.1.0-SNAPSHOT.jar:examples/target/classes" \
  ie.klatt.pyloros.example.PylorosConsoleDemo \
  --library-dir "$HOME/.local/lib/pyloros-java" \
  --library-sha256 "<LIB_SHA256>" \
  --bridge-sha256 "<JNI_SHA256>" \
  --demo --demo-scenario cancel
```

### Windows (PowerShell — note `;` classpath separator)

```powershell
java -cp "target\pyloros-0.1.0-SNAPSHOT.jar;examples\target\classes" `
  ie.klatt.pyloros.example.PylorosConsoleDemo `
  --library-dir $LibDir `
  --library-sha256 "<DLL_SHA256>" `
  --bridge-sha256 "<JNI_SHA256>" `
  --demo --demo-scenario verified
```

## Run Against a Live `pylorosctl serve-proxy` (Real Hardware)

Ensure `pylorosctl serve-proxy` (with protocol v3 support) is running on the
reader host and your `remote.conf` points to it with mTLS 1.3 credentials and a
client `timeout_ms` (e.g. `timeout_ms = 22000`) slightly above the proxy's
15 s presentation window so proxy status codes are never masked by an equal
client timeout. Omit `--timeout-ms` on the CLI to use `timeout_ms` from
`remote.conf`:

### Linux / macOS

```sh
java -cp "target/pyloros-0.1.0-SNAPSHOT.jar:examples/target/classes" \
  ie.klatt.pyloros.example.PylorosConsoleDemo \
  --library-dir "$HOME/.local/lib/pyloros-java" \
  --library-sha256 "<LIB_SHA256>" \
  --bridge-sha256 "<JNI_SHA256>" \
  --config /etc/pyloros/remote.conf \
  --account session-4f92a1 \
  --key piv-p256:/etc/pyloros/keys/alice-piv.pem
```

### Windows (PowerShell)

```powershell
java -cp "target\pyloros-0.1.0-SNAPSHOT.jar;examples\target\classes" `
  ie.klatt.pyloros.example.PylorosConsoleDemo `
  --library-dir $LibDir `
  --library-sha256 "<DLL_SHA256>" `
  --bridge-sha256 "<JNI_SHA256>" `
  --config C:\ProgramData\Pyloros\remote.conf `
  --account session-4f92a1 `
  --key piv-p256:C:\ProgramData\Pyloros\keys\alice-piv.pem
```

> **EMV note (`mastercard-cda`, `visa-fdda`)**: EMV profiles are disabled by
> default and require explicit `--allow-profile mastercard-cda` or
> `--allow-profile visa-fdda`. Production applications accepting EMV tokens must
> verify the account password before starting the attempt and enforce a
> persistent per-account failed-attempt lockout (see `SECURITY.md` in core
> `pyloros`).

## Exit Codes (Shared Across `pyloros-java` and `pyloros-dotnet` Demos)

| Exit Code | Meaning |
| --- | --- |
| `0` | `VERIFIED` — possession factor verified against an enrolled key (also `--help`) |
| `1` | CLI usage, configuration, display (`DISPLAY_FAILED`), reader, transport, TLS, protocol, or internal error |
| `2` | Authentication denied (`REJECTED`, `NOT_VERIFIED`, `HOST_DENIED`, `PROFILE_DENIED`, `EARLY_RESPONSE`) |
| `3` | `CANCELLED` — cancelled programmatically (thread interrupt or `--demo-scenario cancel`) |
| `4` | `TIMEOUT` or `PROMPT_NOT_SHOWN` |
| `10` | Native library verification or loading failure (SHA-256 mismatch, ACL/owner, path, or ABI mismatch) |

> **Signal interruption (`Ctrl-C` / `SIGINT`)**: Pressing `Ctrl-C` invokes the
> JVM shutdown hook, which interrupts the active attempt (`pyloros_attempt_cancel`),
> prints `CANCELLED:` to `stderr`, and waits on a bounded `CountDownLatch` until
> the client and any temporary `--demo` directory (`pyloros-demo-sim-*`) are
> deleted before letting the JVM exit with the platform signal exit status
> (typically `130` on Linux and macOS).
