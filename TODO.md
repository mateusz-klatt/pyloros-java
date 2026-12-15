# Before the first real package

* Protected library directory contract: owner, parent chain and Windows ACLs.
  POSIX checks exist in `NativeLibraries`; Windows ACL checks are not implemented.
* Inspect the installed artifacts for every RID (win-x64, linux-x64, linux-arm64,
  osx-arm64): rpath/runpath, exported symbols (only `JNI_OnLoad` in the bridge),
  dependencies match the core contract (no exported OpenSSL symbols; the library
  coexists in-process with the platform TLS stack), no absolute build paths.
* Maven project and JUnit 5 once the groupId and the Java package name are decided.
* Run the contract test against the real libpyloros, not only the test double.
* Linux sanitizer run (`run-sanitizers.sh` Linux branch has not been executed).
