# Before the first real package

* Protected library directory contract: owner, parent chain and Windows ACLs.
  POSIX checks exist in `NativeLibraries`; Windows ACL checks are not implemented.
* Inspect the installed artifacts for every RID (win-x64, linux-x64, linux-arm64,
  osx-arm64): rpath/runpath, exported symbols (only `JNI_OnLoad` in the bridge),
  dependencies match the core contract (no exported OpenSSL symbols; the library
  coexists in-process with the platform TLS stack), no absolute build paths.
* Verify the `ie.klatt` namespace on Maven Central before any publication.
* Package the native libraries per RID inside or beside the jar, with their SHA-256.
* When native libraries are bundled, add the core THIRD_PARTY_NOTICES (OpenSSL) to the jar.
* Run the contract test against the real libpyloros, not only the test double.
* Linux sanitizer run (`run-sanitizers.sh` Linux branch has not been executed).

# CI

* Windows job: the test double uses pthreads; port it (or build it with MinGW) before
  adding windows-2022 to the matrix.
* JaCoCo floors are the measured 98.9% lines / 89.3% branches (2026-12-15, mock only).
  Left: the Windows branch without POSIX attributes (needs the Windows job), a foreign
  directory owner (needs another account), SHA-256 missing from the JDK, the managed ABI
  check (JNI_OnLoad refuses first), short-circuit branches in the DNS/code checks, and
  the second release of a handle. Close them or exclude them by name, then go to 100%.
* Coverage for the C bridge (gcov) reported to SonarQube Cloud.
* Separate `hardware-test` workflow: manual, master only, maintainer approval, with its
  own CI client certificate. Never a CA key in Actions.
