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
   exit. Every prompt and result line is explicitly labeled
   `[SIMULATION / DEMO — NO HARDWARE]`. `--demo` cannot be combined with
   `--config` or `--key`.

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
   - **Windows**: the directory, both DLLs, and every ancestor directory up to
     the volume root (`C:\`) must be owned by the current user, `SYSTEM`,
     `Administrators`, or `TrustedInstaller`, with no write/modify/delete/DAC
     rights granted to any other SID.

## Build the SDK JAR and JNI Bridge

From the `pyloros-java` repository root:

### Linux / macOS

```sh
# Install the SDK JAR locally (skipping tests if you have not built the mock yet)
mvn -B install -DskipTests

# Build the JNI bridge against a real libpyloros.so / libpyloros.dylib into a protected directory
mkdir -p "$HOME/.local/lib/pyloros-java"
chmod 700 "$HOME/.local/lib/pyloros-java"
cmake -S native -B build/real -DCMAKE_BUILD_TYPE=Release \
  -DPYLOROS_REAL_LIBRARY=/path/to/libpyloros.so
cmake --build build/real
cp build/real/libpyloros* "$HOME/.local/lib/pyloros-java/"
chmod 500 "$HOME/.local/lib/pyloros-java"/libpyloros*
```

Compute the trusted SHA-256 digests once from your verified build:

```sh
# Linux
sha256sum "$HOME/.local/lib/pyloros-java"/libpyloros*
# macOS
shasum -a 256 "$HOME/.local/lib/pyloros-java"/libpyloros*
```

### Windows (PowerShell, x64 Native Tools environment)

```powershell
mvn -B install -DskipTests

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

### Linux / macOS

```sh
mvn -f examples/pom.xml -q compile exec:java \
  -Dexec.args="--library-dir $HOME/.local/lib/pyloros-java \
               --library-sha256 <LIB_SHA256> \
               --bridge-sha256 <JNI_SHA256> \
               --demo --demo-scenario verified"
```

Try other simulated scenarios (`rejected`, `not-verified`, `timeout`, `cancel`)
to inspect each distinct message and exit code:

```sh
mvn -f examples/pom.xml -q compile exec:java \
  -Dexec.args="--library-dir $HOME/.local/lib/pyloros-java \
               --library-sha256 <LIB_SHA256> \
               --bridge-sha256 <JNI_SHA256> \
               --demo --demo-scenario rejected"
```

### Windows (PowerShell)

```powershell
mvn -f examples\pom.xml -q compile exec:java `
  "-Dexec.args=--library-dir $LibDir --library-sha256 <DLL_SHA256> --bridge-sha256 <JNI_SHA256> --demo --demo-scenario verified"
```

## Run Against a Live `pylorosctl serve-proxy` (Real Hardware)

Ensure `pylorosctl serve-proxy` (with protocol v3 enabled) is running on the
reader host and your `remote.conf` points to it with mTLS 1.3 credentials.

### Linux / macOS

```sh
mvn -f examples/pom.xml -q compile exec:java \
  -Dexec.args="--library-dir $HOME/.local/lib/pyloros-java \
               --library-sha256 <LIB_SHA256> \
               --bridge-sha256 <JNI_SHA256> \
               --config /etc/pyloros/remote.conf \
               --account session-4f92a1 \
               --key piv-p256:/etc/pyloros/keys/alice-piv.pem \
               --timeout-ms 15000"
```

### Windows (PowerShell)

```powershell
mvn -f examples\pom.xml -q compile exec:java `
  "-Dexec.args=--library-dir $LibDir --library-sha256 <DLL_SHA256> --bridge-sha256 <JNI_SHA256> --config C:\ProgramData\Pyloros\remote.conf --account session-4f92a1 --key piv-p256:C:\ProgramData\Pyloros\keys\alice-piv.pem --timeout-ms 15000"
```

> **EMV note (`mastercard-cda`, `visa-fdda`)**: EMV profiles are disabled by
> default and require explicit `--allow-profile mastercard-cda` or
> `--allow-profile visa-fdda`. Production applications accepting EMV tokens must
> verify the account password before starting the attempt and enforce a
> persistent per-account failed-attempt lockout (see `SECURITY.md` in core
> `pyloros`).

## Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | `VERIFIED` — possession factor verified against an enrolled key |
| `2` | CLI usage / invalid argument error |
| `3` | `REJECTED` — operator explicitly rejected the request at the reader |
| `4` | `NOT_VERIFIED` — signature did not verify against any enrolled key |
| `5` | `TIMEOUT` — attempt timed out waiting for token/operator |
| `6` | `CANCELLED` — cancelled locally (e.g. `Ctrl-C` or thread interrupt) |
| `7` | `EARLY_RESPONSE` — response arrived before prompt display ACK (denied unless `--allow-early-response` is passed) |
| `8` | Policy refusal (`HOST_DENIED`, `PROFILE_DENIED`) or prompt display failure (`PROMPT_NOT_SHOWN`, `DISPLAY_FAILED`) |
| `9` | Reader, signing, network, TLS, protocol, or contract failure (`BUSY`, `UNAVAILABLE`, `SIGNING_FAILED`, `UNREACHABLE`, `TLS_ERROR`, `PROTOCOL_MISMATCH`, `PROTOCOL_ERROR`, `REMOTE_ERROR`, `INTERNAL_ERROR`, `CONTRACT_ERROR`) |
| `10` | Native library verification/load failure or client setup error (`PylorosException`, `SecurityException`, `UnsatisfiedLinkError`, `IOException`) |
